# TracePort

Windows에서 프로그램 하나를 골라 파일 접근, 특권 사용, 외부 연결과 송수신량을 시간순으로 살펴보는 개인용 로컬 대시보드입니다. 개발 중입니다.

[개발일지](https://log.alki.kr/post/traceport-file-access) · [Qwen3 1.7B 선택 과정](https://log.alki.kr/post/traceport-qwen-review) · [행동 학습과 집계 오류](https://log.alki.kr/post/traceport-behavior-learning)

![모의 데이터로 렌더링한 TracePort 프로세스 모니터](docs/dashboard.png)

모든 이미지는 실제 UI에 합성 데이터를 공급해 캡처했습니다. 프로세스와 연결 대상, 모델 점수, 안내 문구는 설명용 예시입니다. 실제 PC 기록이나 모델 평가 결과는 포함하지 않았습니다.

## 개발 과정

1. **연결 전후 기록** — [monitor.py](monitor.py)에서 프로세스와 TCP 연결을 수집하고 [activity.py](activity.py)에서 Windows 감사 이벤트와 연결했습니다. 단순히 파일을 열어 둔 상태가 읽기·쓰기로 집계되는 오류를 고쳤습니다.
2. **프로그램별 행동 학습** — [behavior.py](behavior.py)에서 1분 단위로 서로 다른 파일 수 등을 집계합니다. EWMA와 CUSUM, River Half-Space Trees, Isolation Forest로 직전까지의 기록과 비교한 뒤 학습 여부를 결정합니다.
3. **검토와 알림** — [alerts.py](alerts.py)에서 위험 점수를 계산합니다. 자동 분석을 켜면 기준에 도달한 건을 로컬 Qwen3 1.7B로 검토하고 근거가 부족한 경우 알림을 보류합니다.
4. **송수신량 측정** — [TraceMeter](meter/Program.cs)가 Windows ETW에서 TCP·UDP 송수신 바이트를 집계합니다. [traffic.py](traffic.py)와 [outbound.py](outbound.py)에서 기존 연결의 송신 이력도 조회합니다. 이벤트 유실과 프로세스 귀속 실패가 있을 수 있습니다.

### 모의 사례 — DemoSync

![학습 제외와 이상도 76점](docs/learning.png)

열림 16개와 읽기 12개는 별도로 집계합니다. 다수 파일 읽기로 이 구간을 학습에서 뺐습니다. 행동 이상도 76점은 위험 점수에 15점으로 반영됩니다.

![위험 점수 75점의 모의 알림](docs/review.png)

일반 파일 읽기 10점, 처음 보는 IP 15점, 5초 이내 연결 10점, 다수 파일 읽기 25점, 행동 이상도 15점을 합친 예시입니다. 백업이나 동기화도 이런 기록을 남길 수 있습니다. 특정 파일의 전송 여부나 사용자 의도를 확정할 수 없고 차단 기능도 없습니다.

## Windows에서 실행

Python 3.11 이상과 PowerShell을 사용하는 개발용 소스입니다. 먼저 일반 권한으로 시작합니다.

~~~powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m unittest -v test_traceport
.\TracePort.cmd
~~~

대시보드는 127.0.0.1의 18743 포트에서 실행됩니다. 공개용 실행기는 가상환경을 우선 사용합니다. 관리자 권한이 필요한 수집기는 자동으로 시작하지 않습니다.

- **송수신량** — .NET 9 SDK로 아래 명령을 실행한 후 대시보드에서 TraceMeter를 켭니다. 관리자 승인이 필요합니다.
- **파일 감사** — 선택 사항입니다. 기본 대시보드를 실행한 뒤 별도로 Audit.cmd를 실행합니다. Windows 감사 정책과 문서·바탕 화면 폴더의 감사 규칙을 변경하므로 본인이 관리하는 테스트 환경에서만 사용하세요. 정상 종료 시 복원을 시도합니다. 강제 종료나 오류 발생 시 복원 여부를 확인하세요.
- **AI 검토** — Ollama에 qwen3:1.7b 모델이 필요합니다. 자동 분석은 화면에서 끌 수 있습니다.
- **프로세스 조사** — 수동 조회 시 실행 파일 이름이 외부 검색 서비스로 전송될 수 있습니다. 별도 WSL Ubuntu 22.04 및 SearXNG, bubblewrap, strace 환경에 의존하며 해당 환경은 저장소에 포함되지 않습니다.

~~~powershell
dotnet publish meter/TraceMeter.csproj -c Release -r win-x64 --self-contained false -p:PublishSingleFile=true -o meter
~~~

## 데이터 관리와 테스트

로컬 앱 데이터의 TracePort 폴더에 SQLite 기록 등이 저장됩니다. 파일명과 접속 정보 등 민감한 정보가 포함될 수 있습니다. 로그나 CSV를 공개 저장소에 커밋하지 마세요. 종료할 때 창만 닫지 말고 **감시 종료**를 사용하세요.

[test_traceport.py](test_traceport.py)는 메모리 안에서 만든 기록만 사용합니다. [스크린샷 스크립트](docs/screenshots.cjs)는 Chrome과 Node.js, Playwright가 필요하며 실제 수집기를 실행하지 않습니다.

~~~powershell
npm install --no-save --package-lock=false playwright
node docs/screenshots.cjs
~~~
