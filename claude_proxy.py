"""
Claude CLI proxy — run this on your host machine (where `claude` is installed and authenticated).
Docker containers call it at http://host.docker.internal:8765/complete

Usage:
    python claude_proxy.py
"""
import json
import subprocess
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = 8765
TIMEOUT = 600


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        print(f"[proxy] {format % args}")

    def _run_claude(self, system_prompt, user_prompt, model):
        """Run the claude CLI subprocess. Returns (stdout, stderr, returncode) or raises on timeout."""
        proc = subprocess.Popen(
            ["claude", "--print", "--model", model, "--system-prompt", system_prompt],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
        try:
            stdout, stderr = proc.communicate(input=user_prompt, timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            raise
        return stdout, stderr, proc.returncode

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length))

        system_prompt = body.get("system_prompt", "")
        user_prompt = body.get("user_prompt", "")
        model = body.get("model", "claude-sonnet-4-6")

        start = time.time()
        try:
            try:
                stdout, stderr, returncode = self._run_claude(system_prompt, user_prompt, model)
            except subprocess.TimeoutExpired:
                print(f"[proxy ERROR] Timeout after {TIMEOUT}s — killed subprocess")
                self._respond(500, {"error": f"Timeout after {TIMEOUT}s"})
                return

            if returncode != 0:
                error_msg = stderr[:500] or stdout[:500]
                print(f"[proxy ERROR] claude CLI failed (exit {returncode}): {error_msg}")
                # Retry once after a short delay for transient failures (rate limits, etc.)
                print("[proxy] Retrying in 20s...")
                time.sleep(20)
                try:
                    stdout, stderr, returncode = self._run_claude(system_prompt, user_prompt, model)
                except subprocess.TimeoutExpired:
                    print(f"[proxy ERROR] Retry timed out after {TIMEOUT}s")
                    self._respond(500, {"error": f"Timeout after {TIMEOUT}s on retry"})
                    return
                if returncode != 0:
                    error_msg = stderr[:500] or stdout[:500]
                    print(f"[proxy ERROR] Retry also failed (exit {returncode}): {error_msg}")
                    self._respond(500, {"error": error_msg})
                    return
                print("[proxy] Retry succeeded")

            latency = round(time.time() - start, 3)
            self._respond(200, {"message": stdout.strip(), "latency": latency})
        except FileNotFoundError:
            print("[proxy ERROR] claude CLI not found — is it in PATH?")
            self._respond(500, {"error": "claude CLI not found"})
        except Exception as e:
            print(f"[proxy ERROR] Unexpected exception: {traceback.format_exc()}")
            self._respond(500, {"error": str(e)})

    def _respond(self, code: int, data: dict):
        payload = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


if __name__ == "__main__":
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"Claude proxy listening on port {PORT} — Docker containers call http://host.docker.internal:{PORT}/complete")
    server.serve_forever()
