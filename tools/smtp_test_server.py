"""캡처 실험용 최소 SMTP 서버 (WSL에서 실행).

실제로 메일을 전달하지 않고, 받은 명령에 표준 응답만 돌려준다.
분석기가 SMTP 명령·응답을 잡는지 확인하기 위한 용도다.

실행:  python3 tools/smtp_test_server.py          (저장소 루트에서, 기본 포트 2525)
       python3 tools/smtp_test_server.py 2525
종료:  Ctrl+C
"""

import socket
import socketserver
import sys

HOSTNAME = "test.smtp.local"
MAX_LINE = 1000          # RFC 5321 한 줄 최대 길이
MAX_MESSAGE = 1_000_000  # DATA 본문 최대 크기
TIMEOUT = 60             # 초


def local_ip() -> str:
    """외부로 나가는 인터페이스(eth0)의 IP. UDP connect는 패킷을 보내지 않는다."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("8.8.8.8", 53))
            return s.getsockname()[0]
        except OSError:
            return "127.0.0.1"


def show(text: str) -> str:
    """터미널 제어 문자를 \\xNN으로 바꿔 로그를 안전하게 출력한다."""
    return "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in text)


class SMTPHandler(socketserver.StreamRequestHandler):
    timeout = TIMEOUT

    def send(self, line: str) -> None:
        self.wfile.write(line.encode("ascii") + b"\r\n")
        self.wfile.flush()
        print(f"  S: {line}")

    def readline(self) -> str | None:
        raw = self.rfile.readline(MAX_LINE + 2)
        if not raw:
            return None
        return raw.decode("latin-1").rstrip("\r\n")

    def handle(self) -> None:
        peer = f"{self.client_address[0]}:{self.client_address[1]}"
        print(f"\n[연결] {peer}")
        try:
            self.session()
        except (TimeoutError, ConnectionError, OSError) as e:
            print(f"[중단] {peer}: {e}")
        print(f"[종료] {peer}")

    def session(self) -> None:
        self.send(f"220 {HOSTNAME} ESMTP test server ready")
        mail_from = None
        rcpts: list[str] = []
        while True:
            line = self.readline()
            if line is None:
                return
            print(f"  C: {show(line)}")
            verb = line.split(" ", 1)[0].split(":", 1)[0].upper()
            upper = line.upper()

            if verb in ("EHLO", "HELO"):
                mail_from, rcpts = None, []
                self.send(f"250 {HOSTNAME} Hello")
            elif upper.startswith("MAIL FROM:"):
                mail_from, rcpts = line[10:].strip(), []
                self.send("250 OK")
            elif upper.startswith("RCPT TO:"):
                if mail_from is None:
                    self.send("503 Bad sequence of commands")
                else:
                    rcpts.append(line[8:].strip())
                    self.send("250 OK")
            elif verb == "DATA":
                if not rcpts:
                    self.send("503 Bad sequence of commands")
                    continue
                self.send("354 End data with <CR><LF>.<CR><LF>")
                size = self.read_data()
                if size is None:
                    return
                print(f"  (본문 {size}바이트 수신: {show(mail_from or '')} → {show(', '.join(rcpts))})")
                mail_from, rcpts = None, []
                self.send("250 OK: message accepted (not delivered)")
            elif verb == "RSET":
                mail_from, rcpts = None, []
                self.send("250 OK")
            elif verb == "NOOP":
                self.send("250 OK")
            elif verb == "QUIT":
                self.send(f"221 {HOSTNAME} closing connection")
                return
            else:
                self.send("502 Command not implemented")

    def read_data(self) -> int | None:
        size = 0
        while True:
            line = self.readline()
            if line is None:
                return None
            if line == ".":
                return size
            size += len(line) + 2
            if size > MAX_MESSAGE:
                self.send("552 Message too large")
                return None


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 2525
    sys.stdout.reconfigure(line_buffering=True)  # tee 등으로 넘겨도 바로 보이게
    with Server(("0.0.0.0", port), SMTPHandler) as server:
        print(f"SMTP 서버 대기 중: {local_ip()}:{port}")
        print("윈도우에서 send_test_mail.py로 위 주소에 메일을 보내세요. 종료: Ctrl+C")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\n서버 종료")


if __name__ == "__main__":
    main()
