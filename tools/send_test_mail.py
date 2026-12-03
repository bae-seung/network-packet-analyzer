"""시험 서버로 메일 한 통을 보내는 클라이언트 (Windows에서 실행).

실행:  py tools/send_test_mail.py <WSL의 IP> [포트]      (저장소 루트에서)
예:    py tools/send_test_mail.py 172.31.84.45 2525

WSL의 IP는 smtp_test_server.py가 처음에 출력하는 주소를 그대로 쓰면 된다.
"""

import smtplib
import sys
from email.message import EmailMessage

FROM = "alice@client.test"
TO = "bob@test.smtp.local"


def main() -> None:
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    host = sys.argv[1]
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 2525

    msg = EmailMessage()
    msg["From"] = FROM
    msg["To"] = TO
    msg["Subject"] = "network design test"
    msg.set_content("Hello from the packet analyzer test.\n")

    # local_hostname을 고정해 캡처 화면에 PC 이름이 나오지 않게 한다.
    with smtplib.SMTP(host, port, local_hostname="client.test", timeout=10) as smtp:
        smtp.set_debuglevel(1)  # 주고받는 명령·응답을 화면에 출력
        smtp.send_message(msg)
    print("\n전송 완료")


if __name__ == "__main__":
    main()
