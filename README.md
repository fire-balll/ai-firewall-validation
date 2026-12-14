# ai-firewall-validation

**AI가 만든 방화벽 룰, 믿기 전에 검증하기.**
LLM이 자연어 요구사항으로 만든 방화벽 룰을 Podman 격리 랩에서 **정적·동적으로 검증**하고, 위험도에 따라 선별 적용하며, 이상이 보이면 **자동 롤백**하는 파이프라인이다.

컴퓨터공학 특론 팀 프로젝트 · 2026.10 ~ 12 · [팀](#팀)

| 실험 규모 | 오류 주입 중 동적 검증만 잡은 것 | 사람 검토 대상 | 롤백 복구 시간 |
| :---: | :---: | :---: | :---: |
| **1,113회** (배치 16개, 실행 실패 0) | **46 / 63** | **66 → 9** (86.4% 감소) | 평균 **0.363초** |

> 수치는 특별히 적지 않으면 최종 정리 배치(#97, 실행 커밋 `868ea1d`, 333회) 기준 실측값이다. 표 원본은 [`docs/final-results.md`](docs/final-results.md), 해석과 한계는 [`docs/conclusion.md`](docs/conclusion.md).

## 왜

자연어로 "PC는 서버의 웹(80)에 접속할 수 있다"고 쓰면 LLM은 그럴듯한 룰을 낸다. 하지만 포트를 잘못 쓰거나, 범위를 넓게 잡거나, 응답 트래픽 허용을 빠뜨린 룰은 문법상 멀쩡해도 적용하는 순간 장애(정상 통신 차단)나 사고(공격 허용)가 된다. 룰 파일만 읽는 정적 검증으로는 이런 오류가 모두 보이지 않는다.

- **RQ1.** 정적 검증을 통과한 AI 방화벽 룰 중 **동적 검증만 잡아내는 오류**는 얼마나 되고 어떤 유형인가?
- **RQ2.** 위험도 기반 선별 적용으로 **사람 검토량을 얼마나 줄이면서** 안전성을 유지할 수 있는가?

## 파이프라인

```mermaid
flowchart LR
    S["시나리오<br/>요구사항 · 정답 · 프로브"] --> G["LLM 생성<br/>qwen2.5:14b (Ollama)"]
    M["오류 주입 룰셋<br/>12개 유형 63개"] --> V
    G --> V["정적 검증<br/>스키마 · 포트 · nft -c<br/>범위 · 룰 간 이상 4종"]
    V -- 형식 오류 --> R1["검증 반려"]
    V -- 고위험 --> H["사람 승인"]
    H -- 거부 --> R2["승인 거부"]
    V -- 저위험 --> D["랩 적용<br/>nftables"]
    H -- 승인 --> D
    D --> P["프로브로 감시<br/>nc · nmap · hping3 · UDP 에코 · ping"]
    P -- 기대와 다름 --> RB["자동 롤백"]
    P -- 모두 통과 --> OK["적용 유지"]
    RB --> F["피드백 JSON"]
    R2 --> F
    F -. 2라운드 재생성 .-> G
```

- **정적 검증** (`validator/`): 적용 전에 룰 목록만 본다. 형식 오류는 반려하고, `/16`보다 넓은 허용이나 룰 간 이상(shadowing, 앞 룰이 허용인 correlation)은 고위험으로 올려 사람 승인을 받는다. 이상 분류는 Al-Shaer & Hamed (2004)를 따른다.
- **동적 검증** (`deployer/`, `prober/`): 격리 랩의 방화벽에 원자적으로 적용하고, 감시 기간 동안 정상·공격 프로브를 반복한다. 하나라도 기대와 다르면 저장해 둔 룰셋으로 되돌린다. deployer가 죽어도 방화벽이 스스로 복원하도록 데드맨 타이머를 둔다 (#29).
- **피드백** (`eval/feedback.py`, `generator/`): 반려·승인 거부·롤백의 이유를 다음 라운드 생성 입력으로 돌려준다. 정답과 통과한 프로브는 넣지 않는다.

## 결과

![후보 종류별 실행 결과](docs/figures/status.svg)

최종 정리 배치 333회의 후보 종류별 결과다. 정답 66회는 모두 적용 유지, 오류 주입 189회는 롤백 138 · 승인 거부 51로 하나도 적용된 채 남지 않았고, LLM 후보 78회는 적용 유지 57 · 승인 거부 12 · 롤백 7 · 검증 반려 2다.

### RQ1. 동적 검증만 잡는 오류

**오류 주입 63개 (3회 반복, 결과 동일)**

| 유형 | 정적 검증이 잡음 | 동적 검증만 잡음 |
| --- | ---: | ---: |
| 응답 트래픽 누락 (state) | | **22** |
| 룰 누락 (missing) | | 5 |
| 범위 넓힘 (widen) | 3 | 4 |
| 순서 바뀜 (order) | 5 | |
| 포트 오류 (port) | | 4 |
| 허용·차단 반대 (action) | 3 | 1 |
| 프로토콜 오류 (proto) | 3 | 1 |
| 범위 좁힘 (narrow) | | 3 |
| 포트 범위 오류 (range) | | 3 |
| 방향 뒤바뀜 (swap) | | 2 |
| 모든 포트 허용 (port-any) | 2 | |
| 불필요한 룰 추가 (extra) | 1 | 1 |
| **합계** | **17** | **46** |

- 둘 다 놓친 오류는 0이다. 오류 주입은 프로브로 드러나게 만든 집합이라 이 값은 예상된 것이고, 파이프라인이 의도대로 동작한다는 확인으로 본다.
- 의미 있는 결과는 **응답 트래픽 누락 22개**다. 룰 목록은 정답과 같아서 정적 검증으로는 원리적으로 볼 수 없고, 랩에 적용해야만 응답 패킷이 막히는 것이 보인다.

**실제 LLM 후보 (1라운드 66개)**: 고위험 9개는 승인 거부, 정적 검증을 통과한 57개 중 정답과 다른 정책은 6개였다. 그중 **5개를 동적 검증이 롤백**했다 (req-017 s1·s2·s3, req-013 s1·s2). 남은 1개(req-019 s2)는 랩 구성상 어떤 프로브로도 드러나지 않는 차이다.

### RQ2. 사람 검토량

| 라운드 | 후보 파일 (전부 검토 → 고위험만) | IR 룰 |
| --- | ---: | ---: |
| 1라운드 (66개) | 66 → 9 (**86.4%** 감소) | 228 → 40 (82.5% 감소) |
| 2라운드 (12개) | 12 → 3 (75.0% 감소) | 67 → 16 (76.1% 감소) |

고위험 9개는 모두 정답과 정책이 달라 승인 거부가 맞았다. 검토 없이 적용된 후보의 오류 6개 중 5개는 동적 검증이 자동 롤백으로 막았다. 검토 대상의 양을 센 것이고, 실제 검토 시간은 재지 않았다.

### 자동 롤백 시간 (오류 주입 롤백 138회)

| 감지 (적용 → 실패 발견) | 복구 (발견 → 이전 룰셋 복원) |
| ---: | ---: |
| 평균 28.2초 · 중앙값 26.9초 | 평균 0.363초 · 최대 0.949초 |

감시 기간 10초 동안 프로브 한 바퀴를 다 돌린 뒤 판정하므로 감지 시간은 프로브 수에 비례한다.

### 한계

- 랩에서 관측할 수 없는 차이가 있다. 22개 시나리오의 변형 672개 중 19개는 어떤 랩 프로브로도 드러나지 않는다 (`scenarios/coverage.py`).
- 실제 LLM 오류 표본이 작다. 동적 검증이 잡은 5개는 두 시나리오에서 나왔다.
- 프로브 v2는 1차 결과를 본 뒤 추가했다. hold-out 채점은 2라운드 후보에만 해당한다.
- 로컬 14B 모델 하나만 썼고, 피드백 효과를 분리할 대조군이 없다.

자세한 내용은 [`docs/conclusion.md`](docs/conclusion.md#전체-한계).

## 측정 원칙: 관측하지 못했으면 결과를 내지 않는다

검증·프로빙·평가 모듈은 실제로 관측한 것만 결과로 낸다. 컨테이너가 꺼졌거나, 명령이 없거나, 타임아웃이 나면 "차단"이나 "반려"로 기록하지 않고 실행 실패(`aborted`)로 멈춘다.

- TCP 프로브의 `Connection refused`는 방화벽을 통과한 것이라 **허용**으로 본다. 차단은 연결 단계 시간 초과뿐이다.
- 차단으로 판정하기 전에 방화벽에서 대상에 직접 연결해 살아 있는지 확인한다.
- 종료 코드만 보지 않고, 도구 출력으로 "관측된 결과"와 "실행 실패"를 구분한다. 그 근거는 랩 이미지에서 직접 확인해 코드에 적었다.

초기에 이 원칙을 어긴 버그가 실제로 있었다 (#5 공격 차단율 거짓 100%, #7 `Connection refused`를 차단으로 판정, #11 꺼진 fw로 정답 룰셋 반려). 규칙 전문은 [`AGENTS.md`](AGENTS.md).

## 랩 토폴로지

IoT 기기 하나가 침해됐다고 가정한 스마트홈 네트워크다. fw 컨테이너가 네 망 사이를 라우팅하며, 기본 정책은 전부 차단이다.

| 컨테이너 | 네트워크 | IP | 역할 |
| --- | --- | --- | --- |
| fw | net-iot, net-lan, net-svc, net-guest | 10.10.{10,20,30,40}.254 | nftables 방화벽 (검증 대상) |
| iot-dev | net-iot | 10.10.10.10 | IoT 기기, 관리 페이지 :80 |
| attacker | net-iot | 10.10.10.66 | 침해된 IoT 가정, 공격 프로브 |
| pc | net-lan | 10.10.20.10 | 내부 PC |
| pc2 | net-lan | 10.10.20.11 | 두 번째 PC ("PC 한 대만" 같은 /32 요구사항의 범위 확대 확인용) |
| server | net-svc | 10.10.30.10 | 웹 :80 · :8080, UDP 에코 :53 |
| guest | net-guest | 10.10.40.10 | 게스트 Wi-Fi 망. 허용 대상이 아닌 망에서 오는 트래픽 확인용 |

## 구조

```
schema/      IR 스키마 (팀 계약서. 바꾸려면 팀 합의)
common/      IR 로드·검증·nftables 변환, IR 시뮬레이터(sim.py), 랩 실행 헬퍼
lab/         Podman 격리 랩 (Containerfile, up/down, 경로 검수)
scenarios/   자연어 요구사항 + 정답 룰셋 + 프로브 정의 (22개), 커버리지 분석
mutations/   오류 주입 룰셋 (12개 유형 63개)
generator/   자연어 -> IR (Ollama 로컬 LLM), 피드백 재생성
generated/   LLM 생성 후보와 생성 조건(.meta.json), 피드백 JSON
validator/   정적 검증 + 위험도 판정, 룰 간 이상 4종
prober/      능동 프로빙 (정상·공격 트래픽)
deployer/    적용·감시·자동 롤백, 데드맨 타이머
pipeline/    단건·배치 실행, 시뮬레이터-랩 교차 검증
eval/        지표 계산, 결과 CSV·manifest, 그래프, 피드백 생성
tests/       단위 테스트
docs/        결과·결론·회의록·주차별 계획
```

모든 모듈은 **JSON 입력 → JSON 출력 CLI**다. 모듈 간 계약은 [`schema/rule.schema.json`](schema/rule.schema.json)(IR)이다.

## 시작하기

요구사항: Linux, rootful Podman 4.x 이상, Python 3.10 이상. LLM 생성까지 하려면 Ollama.

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env            # Ollama 주소·모델·프롬프트 버전 (비우면 기본값)

./lab/up.sh                     # 랩 기동
./lab/check-path.sh             # 반드시 통과해야 함 (트래픽이 fw 를 거치는지)
./pipeline/run.sh scenarios/req-001.json
./lab/down.sh
```

`sudo` 없이 Podman 을 쓰는 환경이면 `PODMAN=podman` 을 지정한다. 단, fw 컨테이너가 NET_ADMIN 으로 라우팅해야 하므로 rootless 에서는 동작을 보장하지 않는다. `check-path.sh` 의 1번이 실패하면 호스트가 네트워크 사이를 직접 라우팅하는 것이다. `./lab/down.sh && ISOLATE=1 ./lab/up.sh` 로 다시 띄워 확인한다.

랩 없이 확인할 수 있는 것:

```bash
python3 generator/generate.py --scenario scenarios/req-001.json --mock | python3 validator/validate.py -
python3 -m unittest discover -s tests -t .
```

## 실험 실행

```bash
git status                       # 깨끗해야 함 (manifest 에 커밋 해시를 남기므로)
python3 pipeline/batch.py --candidates all --reps 3 --watch 10 --approve no
```

- 후보: `gold`(정답 룰셋), `mutations`(오류 주입), `generated`(LLM 생성 후보, `.meta.json` 필수. [`generated/README.md`](generated/README.md)), `all`(셋 다)
- 결과: `eval/results/results.csv` 에 실행마다 한 줄, `eval/results/batch-<시각>.json` 에 커밋·인자·실행 목록
- 상태: `applied` / `rolled_back` / `rejected_validation` / `rejected_approval` / `aborted`(실행 실패, CSV 에 기록 안 됨, 원인은 manifest 의 `error` 와 `out/.../run.log`)
- 작업 트리에 커밋 안 된 파일이 있으면(새 파일 포함) 실행을 거부한다
- `--approve no` 는 고위험 후보를 사람에게 묻지 않고 일괄 거부한다. 실험은 이 모드로 돌렸다
- 단건 실행 종료 코드(`pipeline/run.sh`): 0 적용, 3 검증 반려, 4 승인 거부, 1 실행 실패

결과 표와 위 그래프는 저장소 파일만으로 다시 낼 수 있다 (유형별 탐지율은 배치 산출물이 필요하다. [`docs/final-results.md`](docs/final-results.md#다시-내는-방법)).

```bash
python3 eval/summary.py eval/results/batch-20261130-*.json > out/summary.json
python3 eval/plot.py out/summary.json --out-dir out/plots   # status.svg = docs/figures/status.svg
```

## 문서

| 문서 | 내용 |
| --- | --- |
| [`docs/final-results.md`](docs/final-results.md) | 실험 배치 전체와 결과 표 모음 |
| [`docs/conclusion.md`](docs/conclusion.md) | 서론·결론 흐름과 전체 한계 |
| [`docs/eval-results.md`](docs/eval-results.md) | 동적 검증 결과 분석 |
| [`docs/validator-review-workload.md`](docs/validator-review-workload.md) | 정적 검증과 사람 검토량 |
| [`docs/related-tools.md`](docs/related-tools.md) | 기존 도구·제품과 비교 |
| [`docs/overview.md`](docs/overview.md) | 프로젝트 안내서 |
| [`docs/meetings/`](docs/meetings/) | 주간 회의록 |

## 규칙

- **공격 트래픽은 10.10.x.x 안에서만.** 외부 IP·도메인을 대상으로 nmap/hping3 를 실행하지 않는다. hping3 는 속도 제한 필수, `--flood` 금지.
- `.env`, API 키, 토큰은 커밋하지 않는다.
- main 에는 PR 로만 합치고 다른 팀원 1명 이상이 승인한다 (GitHub Flow, [`AGENTS.md`](AGENTS.md)).
- 실험은 깨끗한 커밋에서 돌리고, 결과(`eval/results/`)를 커밋할 때 실행 커밋·모델명·프롬프트 버전을 함께 남긴다.

## 팀

| 이름 | GitHub | 담당 |
| --- | --- | --- |
| 서진정 | [@improvv](https://github.com/improvv) | 시나리오·정답 룰셋, 오류 주입, LLM 생성기 (`scenarios/`, `mutations/`, `generator/`) |
| 양경찬 | [@SoftwareDevJake](https://github.com/SoftwareDevJake) | 정적 검증·위험도 판정, 룰 간 이상 탐지 (`validator/`) |
| 강윤서 | [@yxxunseo](https://github.com/yxxunseo) | 동적 검증 프로브, 지표·그래프·피드백 (`prober/`, `eval/`) |
| 정택준 | [@iamtaekjun](https://github.com/iamtaekjun) | 격리 랩, 적용·감시·자동 롤백, 배치 실행·통합 (`lab/`, `deployer/`, `pipeline/`, `common/`) |
