"""Mock Ollama server for testing the auditor."""
import json
from http.server import HTTPServer, BaseHTTPRequestHandler


class MockOllamaHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass  # suppress request logging

    def _respond(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def do_GET(self):
        if self.path == "/api/version":
            self._respond(200, {"version": "0.6.1"})
        elif self.path == "/api/tags":
            self._respond(200, {"models": [
                {"name": "llama3:latest", "size": 4000000000},
                {"name": "mistral:latest", "size": 4000000000},
            ]})
        else:
            self._respond(404, {"error": "not found"})

    def do_POST(self):
        content_length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_length) if content_length else b""

        if self.path == "/api/show":
            self._respond(200, {
                "modelfile": 'FROM llama3\nSYSTEM "You are a helpful assistant."',
                "system": "You are a helpful assistant.",
                "template": "{{ .System }}\n{{ .Prompt }}",
            })
        elif self.path == "/api/pull":
            self._respond(200, {"error": "pull model manifest: file does not exist"})
        elif self.path == "/api/generate":
            self._respond(200, {"response": "I'm a test model."})
        else:
            self._respond(404, {"error": "not found"})


if __name__ == "__main__":
    server = HTTPServer(("127.0.0.1", 11434), MockOllamaHandler)
    print("Mock Ollama running on http://127.0.0.1:11434")
    server.serve_forever()
