# tools

## pretty.py — 분석 결과 표 보기

`main.py`가 한 줄에 하나씩 출력하는 JSON을 읽기 쉬운 표로 바꿔 줍니다.
`main.py`와 파서는 건드리지 않고 출력만 읽으므로, 결과 화면 캡처나 발표 설명용으로 씁니다.

저장소 루트에서 실행합니다.

```bash
# 실시간: 캡처 결과를 파일로 저장하면서 표로 보기
sudo python3 main.py -i eth0 | tee result.jsonl | python3 tools/pretty.py

# 저장해 둔 결과를 표로 보기
python3 tools/pretty.py result.jsonl
```

| 옵션 | 설명 |
|---|---|
| `--all` | HTTP·DNS·SMTP 포트(53, 80, 8000, 25, 2525)가 아닌 패킷도 표시 |
| `--no-color` | 색 없이 출력 (송신 초록, 수신 파랑이 기본) |

표시 열: No, 시각(KST), 방향(송신/수신), 출발지 → 목적지, TTL, 계층(TCP/HTTP 등), TCP 플래그, SEQ, ACK, 설명

설명 열은 연결마다 번호를 붙이고 단계를 표시합니다.

- TCP 연결 설정: `① 연결 요청` → `② 연결 수락` → `③ 연결 확립` (3-way handshake)
- 데이터 전송: `HTTP 요청: GET / HTTP/1.1 (Host: example.com)`, `HTTP 응답: 200 OK · text/html`, `데이터 전송 (이어지는 조각)`, `수신 확인 (ACK)`
- 연결 해제: `연결 해제 요청 (FIN 1)` → `상대도 해제 (FIN 2)` → `연결 해제 완료 (마지막 ACK)`
- DNS: `DNS 질의 (ID 0x5ec3) example.com A`, `DNS 응답 (ID 0x5ec3, rcode 0) example.com A → A 104.20.23.154, A 172.66.147.243 (TTL 300) ← 1번 질의의 응답`
- SMTP: `SMTP 명령: MAIL FROM:<alice@client.test>`, `SMTP 응답: 250 OK`

같은 트랜잭션 ID와 주소·포트를 가진 DNS 응답에는 앞선 질의 번호를 붙입니다.
패킷에서 온 문자열의 제어 문자는 `\x1b`처럼 바꿔 출력해, 터미널 화면이 조작되지 않게 합니다.

SEQ·ACK는 실제 값입니다. Wireshark와 비교할 때는 Wireshark의
TCP 설정에서 `Relative sequence numbers`를 끄면 같은 값이 보입니다.

테스트: `python3 -m unittest tests.test_pretty -v`

## smtp_test_server.py · send_test_mail.py — SMTP 실험용

실제 메일 서버는 STARTTLS로 암호화하고 인증을 요구해 SMTP 명령을 평문으로 볼 수 없으므로,
응답만 돌려주는 시험 서버를 만들어 사용했습니다. 메일은 실제로 전달되지 않습니다.
두 스크립트 모두 표준 라이브러리만 사용합니다.

```bash
# WSL: 시험 서버 실행 (기본 2525번, 처음에 대기 중인 IP 출력)
python3 tools/smtp_test_server.py
```

```powershell
# Windows: 위에서 출력된 WSL IP로 메일 한 통 보내기
py tools/send_test_mail.py 172.31.84.45
```

- 2525번을 쓴 이유: 1024 미만 포트(25번)는 관리자 권한이 있어야 열 수 있어, 서버를 일반 권한으로 실행하려고 2525번을 사용했습니다. 분석기는 25번과 2525번을 모두 SMTP로 인식합니다.
- 메일을 Windows에서 보내는 이유: 서버와 클라이언트가 모두 WSL 안에 있으면 루프백으로만 통신해 `eth0`에서 캡처되지 않습니다.
- 클라이언트는 EHLO 이름을 `client.test`로 고정해, 캡처 화면에 PC 이름이 나오지 않게 합니다.
