import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from fixpoint.agent.llm import LLMError, OpenAICompatible


class Handler(BaseHTTPRequestHandler):
    seen: list = []

    def do_POST(self):  # noqa: N802
        body = self.rfile.read(int(self.headers.get("content-length", 0)))
        Handler.seen.append((self.path, self.headers.get("authorization"), json.loads(body)["model"]))
        if self.path == "/old/chat/completions":
            self.send_response(307)
            self.send_header("Location", "/new/chat/completions")
            self.end_headers()
            return
        if self.path == "/plain/chat/completions":
            reply, ctype = b"OK", "text/plain"
        else:
            reply = json.dumps({"choices": [{"message": {"content": "{\"verdict\": \"uncertain\"}"}}],
                                "usage": {"prompt_tokens": 3, "completion_tokens": 2}}).encode()
            ctype = "application/json"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)

    def log_message(self, *args):
        pass


@pytest.fixture
def server(monkeypatch):
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    srv = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    Handler.seen = []
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_redirect_keeps_the_post_body_and_credentials(server):
    client = OpenAICompatible(server + "/old", "m", "secret", max_retries=1)
    reply = client.chat([{"role": "user", "content": "hi"}])
    assert reply.content == "{\"verdict\": \"uncertain\"}" and reply.usage["completion_tokens"] == 2
    assert Handler.seen == [("/old/chat/completions", "Bearer secret", "m"),
                            ("/new/chat/completions", "Bearer secret", "m")]


def test_non_json_reply_fails_fast_with_details(server):
    client = OpenAICompatible(server + "/plain", "m", "secret", max_retries=3)
    with pytest.raises(LLMError, match="text/plain.*OK"):
        client.chat([{"role": "user", "content": "hi"}])
    assert len(Handler.seen) == 1
