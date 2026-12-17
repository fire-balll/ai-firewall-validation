# ai-firewall-validation

**AI가 만든 방화벽 룰, 믿기 전에 검증하기.**

LLM이 만든 방화벽 룰을 격리 랩에서 **정적·동적으로 검증**한다.
위험한 룰은 사람에게 넘기고, 적용 뒤 이상이 보이면 **자동으로 롤백**한다.

컴퓨터공학 특론 팀 프로젝트 · 2026.10 ~ 12 · [팀](#팀)

| **1,113회** | **46 / 63** | **66 → 9** | **0.363초** |
| :---: | :---: | :---: | :---: |
| 실험 실행 (실패 0) | 동적 검증만 잡은 오류 | 사람 검토 대상 (86.4%↓) | 평균 롤백 복구 |

> 최종 정리 배치(#97, 커밋 `868ea1d`) 기준 실측값이다.
> 표 원본: [`docs/final-results.md`](docs/final-results.md) · 해석과 한계: [`docs/conclusion.md`](docs/conclusion.md)

## 왜

"PC는 서버의 웹(80)에 접속할 수 있다"라고 쓰면 LLM은 그럴듯한 룰을 낸다.
하지만 이런 룰은 문법이 멀쩡해도 적용하는 순간 장애나 사고가 된다.

- 포트를 잘못 씀 (80 → 8080)
- 범위를 너무 넓게 잡음 (/32 → any)
- 응답 트래픽 허용을 빠뜨림 → 통신 전체가 끊김

룰 파일만 읽는 정적 검증으로는 이 중 일부가 보이지 않는다.

- **RQ1.** 정적 검증을 통과한 룰 중 **동적 검증만 잡는 오류**는 얼마나 되고, 어떤 유형인가?
- **RQ2.** 고위험만 사람이 검토하면 **검토량을 얼마나 줄이면서** 안전을 지킬 수 있는가?

## 파이프라인

![시스템 아키텍처](docs/figures/architecture.png)

후보 룰은 각자 PC의 로컬 LLM(Ollama)으로 만들어 저장소에 커밋한다.
오류 주입 룰셋(`mutations/`)은 LLM이 아니라 팀이 직접 작성했다.
검증 VM이 배치로 정적 검증부터 Podman 격리 랩 적용·감시·롤백까지 돌린다.
실험에서는 고위험 후보를 사람이 보지 않고 일괄 거부로 처리했다.

피드백은 배치를 돌린 머신에서 `eval/feedback.py`가 실행 산출물(`validation.json`·`deploy.json`)을 읽어 만들고 `generated/`에 커밋한다.
2라운드 후보는 이 피드백으로 팀원 PC의 LLM이 다시 만든다(`generate.py --feedback`).
커밋된 피드백 12개는 모두 Mac rootless 랩 배치(#47, #71 → #73)에서 나왔다.

<details>
<summary>단계 흐름 (텍스트)</summary>

```mermaid
flowchart TD
    S["시나리오<br/>요구사항 · 정답 · 프로브"] --> G["LLM 생성<br/>qwen2.5:14b"]
    M["오류 주입 룰셋 (직접 작성)<br/>12개 유형 63개"] --> V
    G --> V["정적 검증<br/>문법 · 범위 · 룰 충돌"]
    V -->|형식 오류| R1["검증 반려"]
    V -->|고위험| H["사람 승인"]
    V -->|저위험| D["랩에 적용<br/>nftables"]
    H -->|승인| D
    H -->|거부| R2["승인 거부"]
    D --> P["프로브로 감시<br/>TCP · UDP · ICMP"]
    P -->|모두 통과| OK["적용 유지"]
    P -->|기대와 다름| RB["자동 롤백"]
    R1 --> F["피드백 JSON<br/>feedback.py → generated/ 커밋"]
    R2 --> F
    RB --> F
    F -.->|2라운드 재생성| G
```

</details>

| 단계 | 하는 일 |
| --- | --- |
| **정적 검증**<br/>`validator/` | 적용 전에 룰 목록만 본다.<br/>형식 오류는 반려하고, 넓은 허용(`/16` 초과)과 룰 간 충돌은 고위험으로 올린다. |
| **동적 검증**<br/>`deployer/` `prober/` | 랩의 방화벽에 적용하고 정상·공격 트래픽을 보낸다.<br/>하나라도 기대와 다르면 이전 룰셋으로 되돌린다. |
| **안전장치**<br/>`deployer/deadman.py` | deployer가 죽어도 방화벽이 스스로 이전 룰셋으로 복원한다 (데드맨 타이머). |
| **피드백**<br/>`eval/feedback.py` | 반려·거부·롤백 이유를 다음 생성의 입력으로 돌려준다.<br/>정답과 통과한 프로브는 넣지 않는다. |

## 결과

![후보 종류별 실행 결과](docs/figures/status.svg)

최종 정리 배치 333회의 결과다.

- **정답 66회:** 모두 적용 유지
- **오류 주입 189회:** 롤백 138 · 승인 거부 51 → 적용된 채 남은 오류 없음
- **LLM 후보 78회:** 적용 유지 57 · 승인 거부 12 · 롤백 7 · 검증 반려 2

### RQ1. 동적 검증만 잡는 오류

오류 주입 63개를 3회씩 돌렸고, 세 번 모두 결과가 같았다.

| 오류 유형 | 정적 검증이 잡음 | 동적 검증만 잡음 |
| --- | :---: | :---: |
| 응답 트래픽 누락 `state` | – | **22** |
| 룰 누락 `missing` | – | 5 |
| 범위 넓힘 `widen` | 3 | 4 |
| 순서 바뀜 `order` | 5 | – |
| 포트 오류 `port` | – | 4 |
| 허용·차단 반대 `action` | 3 | 1 |
| 프로토콜 오류 `proto` | 3 | 1 |
| 범위 좁힘 `narrow` | – | 3 |
| 포트 범위 오류 `range` | – | 3 |
| 방향 뒤바뀜 `swap` | – | 2 |
| 모든 포트 허용 `port-any` | 2 | – |
| 불필요한 룰 `extra` | 1 | 1 |
| **합계** | **17** | **46** |

- **핵심은 응답 트래픽 누락 22개다.** 룰 목록이 정답과 같아서 정적 검증으로는 원리적으로 볼 수 없다. 랩에 적용해야만 드러난다.
- 둘 다 놓친 오류는 0이다. 오류 주입은 프로브에 드러나게 만든 집합이라 예상된 값이다.

**실제 LLM 후보 (1라운드 66개)**

- 고위험 9개 → 승인 거부
- 정적 검증을 통과한 57개 중 정답과 다른 정책 6개
  - **5개는 동적 검증이 롤백** (req-017 s1·s2·s3, req-013 s1·s2)
  - 1개(req-019 s2)는 랩 구성상 어떤 프로브로도 드러나지 않는 차이

### RQ2. 사람 검토량

모든 후보를 검토하는 대신 고위험만 검토했을 때의 검토 대상 수다.

| 라운드 | 후보 파일 | IR 룰 |
| --- | :---: | :---: |
| 1라운드 | 66 → 9 (**−86.4%**) | 228 → 40 (−82.5%) |
| 2라운드 | 12 → 3 (−75.0%) | 67 → 16 (−76.1%) |

- 고위험 9개는 모두 정답과 달랐다. 승인 거부가 맞았다.
- 검토 없이 적용된 오류 6개 중 5개는 자동 롤백으로 막았다.
- 검토 대상의 양만 셌고, 실제 검토 시간은 재지 않았다.

### 자동 롤백 시간

오류 주입이 롤백된 138회 기준이다.

| 구간 | 평균 | 기타 |
| --- | :---: | :---: |
| 감지 (적용 → 실패 발견) | 28.2초 | 중앙값 26.9초 |
| 복구 (발견 → 이전 룰셋 복원) | **0.363초** | 최대 0.949초 |

감지는 감시 기간(10초) 동안 프로브를 한 바퀴 다 돌린 뒤 판정해서 프로브 수에 비례한다.

### 한계

- **관측할 수 없는 차이가 있다.** 변형 672개 중 19개는 어떤 랩 프로브로도 드러나지 않는다.
- **LLM 오류 표본이 작다.** 동적 검증이 잡은 5개는 두 시나리오에서 나왔다.
- **프로브 v2는 결과를 보고 추가했다.** hold-out 채점은 2라운드 후보에만 해당한다.
- **일반화에 한계가 있다.** 로컬 14B 모델 하나만 썼고, 피드백 효과를 가를 대조군이 없다.

자세한 내용은 [`docs/conclusion.md`](docs/conclusion.md#전체-한계).

## 측정 원칙

> **관측하지 못했으면 결과를 내지 않는다.**

컨테이너가 꺼졌거나, 명령이 없거나, 타임아웃이 나면 "차단"이나 "반려"로 기록하지 않는다.
실행 실패(`aborted`)로 멈추고 결과에서 뺀다.

- `Connection refused`는 방화벽을 **통과**한 것이라 허용으로 본다. 차단은 연결 단계 시간 초과뿐이다.
- 차단으로 판정하기 전에, 방화벽에서 대상에 직접 연결해 살아 있는지 확인한다.
- 종료 코드만 보지 않는다. 도구 출력으로 "관측된 결과"와 "실행 실패"를 구분하고, 그 근거를 랩 이미지에서 확인해 코드에 적었다.

이 원칙은 실제 버그에서 나왔다.

| 이슈 | 무엇이 결과로 둔갑했나 |
| --- | --- |
| #5 | attacker가 꺼져 있는데 "공격 차단"으로 기록 → 차단율 거짓 100% |
| #7 | `Connection refused`(방화벽 통과)를 "차단"으로 판정 |
| #11 | fw가 꺼져 있는데 정답 룰셋을 "검증 반려"로 기록 |

규칙 전문은 [`AGENTS.md`](AGENTS.md).

## 랩 토폴로지

IoT 기기 하나가 침해됐다고 가정한 스마트홈 네트워크다.
fw 컨테이너가 네 망 사이를 라우팅하고, 기본 정책은 전부 차단이다.

| 컨테이너 | IP | 역할 |
| --- | --- | --- |
| fw | 10.10.{10,20,30,40}.254 | nftables 방화벽 (검증 대상), 네 망에 모두 연결 |
| iot-dev | 10.10.10.10 | IoT 기기, 관리 페이지 :80 |
| attacker | 10.10.10.66 | 침해된 IoT 기기, 공격 프로브 출발지 |
| pc | 10.10.20.10 | 내부 PC |
| pc2 | 10.10.20.11 | 두 번째 PC (/32 요구사항의 범위 확대 확인용) |
| server | 10.10.30.10 | 웹 :80 · :8080, UDP 에코 :53 |
| guest | 10.10.40.10 | 게스트 Wi-Fi (허용 대상이 아닌 망) |

망 구성: IoT `10.10.10.0/24` · 내부 PC `10.10.20.0/24` · 서버 `10.10.30.0/24` · 게스트 `10.10.40.0/24`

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

| 팀원 | 담당 | 디렉터리 |
| --- | --- | --- |
| **서진정**<br/>[@improvv](https://github.com/improvv) | 시나리오·정답 룰셋, 오류 주입, LLM 생성기 | `scenarios/`<br/>`mutations/`<br/>`generator/` |
| **양경찬**<br/>[@SoftwareDevJake](https://github.com/SoftwareDevJake) | 정적 검증·위험도 판정, 룰 간 이상 탐지 | `validator/` |
| **강윤서**<br/>[@yxxunseo](https://github.com/yxxunseo) | 동적 검증 프로브, 지표·그래프·피드백 | `prober/`<br/>`eval/` |
| **정택준**<br/>[@iamtaekjun](https://github.com/iamtaekjun) | 격리 랩, 적용·감시·자동 롤백, 배치 실행·통합 | `lab/` `deployer/`<br/>`pipeline/` `common/` |
