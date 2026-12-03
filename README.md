# network-packet-analyzer
Python-based Network Packet Capture and Analysis Project

Python 3.12 / Ubuntu 24.04 LTS (WSL2) / Linux AF_PACKET Raw Socket 기반
네트워크 패킷 캡처·분석 팀 프로젝트입니다.

내 컴퓨터가 보내고 받는 Ethernet 프레임을 Raw Socket으로 직접 캡처하고,
Ethernet → IPv4 → TCP/UDP → HTTP/1.1·DNS·SMTP 순서로 헤더를 해석합니다.
결과는 Wireshark와 같은 패킷으로 비교해 검증했습니다.

## 역할 분담
| 팀원 | 담당 파일 |
|---|---|
| 이수호 | `capture/capture.py`, `main.py` 초기 골격 |
| 구본준 | `parsers/packet_parser.py`, `tools/pretty.py` |
| 배승준 | `parsers/http_parser.py`, `parsers/smtp_parser.py` |
| 박수빈 | `parsers/dns_parser.py`, `tests/test_packets.py` (DNS 검증) |
| 공동 | `main.py` 통합, `docs/INTERFACE.md` 합의 |

모듈 간 입출력 형식은 [공통 인터페이스](docs/INTERFACE.md)에 정의되어 있습니다.

## 구조
```
capture/capture.py       AF_PACKET Raw Socket으로 프레임 수신, 송신/수신 구분
parsers/packet_parser.py Ethernet · IPv4 · TCP · UDP 헤더 해석
parsers/http_parser.py   HTTP/1.1 요청·응답 (요청 줄, 상태 코드, 헤더)
parsers/dns_parser.py    DNS 질의·응답 (ID, 질문, A/AAAA 응답, 이름 압축)
parsers/smtp_parser.py   SMTP 명령·응답 (EHLO, MAIL FROM, RCPT TO, DATA, 응답 코드)
main.py                  포트로 응용 파서 선택, 결과를 한 줄에 하나씩 JSON 출력
tools/pretty.py          JSON 결과를 표로 표시 (TCP 연결 단계, DNS 질의·응답 짝짓기)
tools/smtp_test_server.py  SMTP 실험용 최소 메일 서버 (WSL에서 실행)
tools/send_test_mail.py    시험 서버로 메일 한 통을 보내는 클라이언트 (Windows에서 실행)
tests/                   단위 테스트 186개
```

외부 Python 패키지는 사용하지 않습니다 (표준 라이브러리만 사용).

## 실행 환경
- Windows 11 + WSL2 Ubuntu 24.04 LTS, Python 3.12
- 캡처 인터페이스: WSL의 `eth0` (`ip -br link`로 확인)
- Raw Socket을 열기 위해 분석기는 `sudo`로 실행합니다.

계획 단계에서는 Ubuntu 가상머신을 사용하려 했으나, 같은 Linux 커널의 AF_PACKET을 쓸 수 있는 WSL2로 바꿨습니다.

## 실행 방법
저장소 루트에서 실행합니다.

```bash
# 분석 결과를 파일로 저장하면서 표로 보기 (Ctrl+C로 종료)
sudo python3 main.py -i eth0 | tee ~/result.jsonl | python3 tools/pretty.py

# JSON만 출력
sudo python3 main.py -i eth0

# 캡처 동작만 확인 (헤더 분석 없이 시각·방향·프레임 길이만)
sudo python3 main.py -i eth0 --capture-only

# 지정한 프레임 수만큼 캡처하고 종료
sudo python3 main.py -i eth0 --count 50

# 저장해 둔 결과를 다시 표로 보기
python3 tools/pretty.py ~/result.jsonl
```

표 출력 옵션은 [tools/README.md](tools/README.md)를 참고합니다.

## 실험 절차 (Wireshark 비교)
DNS·HTTP·SMTP를 한 번에 실행하고, 같은 순간 tcpdump로 저장한 원본을 Wireshark로 열어 비교했습니다.
터미널마다 `sudo -v`로 미리 인증해 두면 실행 중에 비밀번호를 묻지 않습니다.

1. WSL 터미널 1 — 시험 메일 서버: `python3 tools/smtp_test_server.py` (2525번에서 대기, 처음 출력되는 IP 확인)
2. WSL 터미널 2 — 원본 저장:
   `sudo tcpdump -i eth0 -w ~/capture.pcap 'udp port 53 or tcp port 80 or tcp port 2525'`
3. WSL 터미널 3 — 분석기: `sudo python3 main.py -i eth0 | tee ~/result.jsonl | python3 tools/pretty.py`
4. WSL 터미널 4 — 요청 보내기 (각 1회):
   - DNS: `dig @8.8.8.8 example.com`
   - HTTP: `curl -sS -D - -o /dev/null http://example.com/`
5. Windows PowerShell — 메일 보내기: `py tools/send_test_mail.py <1번에서 확인한 WSL IP>`
6. 분석기와 tcpdump를 Ctrl+C로 종료하고, tcpdump의 `N packets captured`와 표의 `표시한 패킷 N개`가 같은지 확인
7. `cp ~/capture.pcap /mnt/c/Users/<사용자>/Downloads/`로 꺼내 Windows의 Wireshark로 열기
   - TCP 설정에서 `Relative sequence numbers`를 끄면 SEQ·ACK가 표와 같은 실제 값으로 보입니다.
   - 2525번은 `분석 → 다른 형식으로 디코드`에서 SMTP로 지정합니다.
   - TCP 흐름은 `통계 → 흐름 그래프`(플로 유형 `TCP Flows`)로 비교합니다.

외부 DNS 서버(8.8.8.8)를 지정한 이유: WSL 기본 설정으로 질의하면 eth0을 지나지 않아 캡처되지 않습니다.
메일을 Windows에서 보내는 이유: 서버와 클라이언트가 모두 WSL 안에 있으면 루프백으로만 통신해 eth0에 나타나지 않습니다.

## 검증 결과
2026-11-25 WSL2 `eth0`에서 위 절차로 한 번 실행한 결과입니다.

| 구간 | 패킷 | 확인 내용 |
|---|---|---|
| DNS (UDP 53) | 2 | 트랜잭션 ID 0x5ec3, example.com A 레코드 2개, TTL 300 |
| HTTP (TCP 80) | 12 | 3-way handshake, GET / HTTP/1.1 (Host: example.com), 200 OK, 연결 해제 |
| SMTP (TCP 2525) | 21 | 220 → EHLO → MAIL FROM → RCPT TO → DATA → 354 → 250 → QUIT → 221 |
| 합계 | 35 | tcpdump 35개 = 분석기 35개, 송신과 수신 모두 캡처 |

Wireshark와 비교해 순서, 주소·포트, TCP 플래그, SEQ·ACK, DNS ID·응답 IP·TTL, HTTP·SMTP 명령과 응답 코드가 모두 일치했습니다.

단위 테스트: `python3 -m unittest discover -s tests` → 186개 통과

| 테스트 파일 | 대상 | 개수 |
|---|---|---|
| `test_capture.py` | 캡처 (소켓 모의 객체) | 6 |
| `test_packet_parser.py` | Ethernet·IPv4·TCP·UDP | 28 |
| `test_http_parser.py` | HTTP/1.1 | 27 |
| `test_packets.py` | DNS | 42 |
| `test_smtp_parser.py` | SMTP | 61 |
| `test_pretty.py` | 표 출력 | 17 |
| `test_main.py` | 응용 파서 선택과 JSON 출력 | 5 |

## 한계
- TCP 재조립을 하지 않습니다. 여러 조각으로 나뉜 응용 데이터는 첫 조각만 해석합니다.
- DNS는 A·AAAA 레코드만 IP로 해석하고, CNAME·MX 등은 레코드 종류만 표시합니다.
- HTTPS처럼 암호화된 통신은 내용을 해석할 수 없습니다. HTTP는 HTTP/1.1만 지원합니다.
- IPv6, VLAN, 조각난 IP 패킷은 분석하지 않습니다. IP·TCP·UDP 체크섬은 검증하지 않습니다.
- 재전송과 중복 ACK는 별도로 표시하지 않습니다.

## 주의사항
본인 소유 또는 허가된 네트워크에서만 캡처합니다.
실제 패킷 파일, 로그, 비밀번호, 인증 정보는 저장소에 올리지 않습니다.
