# 에이전트 버전과 노드별 heartbeat

## 빌드 버전

- 버전은 `cmd/agentkubenetwork`의 `var version = "dev"`이며 링크 시 `-ldflags "-X main.version=<X.Y.Z>"`로 정한다.
- `Makefile`은 `VERSION`을 지정하지 않으면 `git describe --tags --always --dirty` 결과에서 맨 앞의 `v`를 뺀 값을 쓴다. 결과나 직접 지정한 값이 비어 있으면 `dev`를 쓴다. `build`와 `image-binaries` 모두 ASCII 영문자·숫자와 `+`, `.`, `-`, `_`만으로 이루어진 1바이트에서 64바이트 사이의 버전만 링크할 때 넘긴다(`image-binaries`는 `-s -w` 유지). 태그 `vX.Y.Z`에서 새로 clone해 빌드하면 `X.Y.Z`가 된다. 태그가 아닌 트리는 `0.1.0-7-g4fdb6c2-dirty` 같은 describe 문자열, git 정보가 없으면 `dev`다. `make VERSION=0.2.0 image-binaries`처럼 직접 지정할 수도 있다.
- `agentkubenetwork -version`은 stdout에 `agentkubenetwork <version>` 한 줄을 쓰고 종료 코드 0으로 끝난다. 다른 플래그·환경 변수 검증보다 먼저 응답하므로 설정이 잘못된 환경에서도 설치된 빌드를 확인할 수 있다.
- `-source=ebpf` 실행은 `-log-level`이 `info`/`debug`일 때 stderr에 `agentkubenetwork: starting version=<version>` 한 줄을 쓴다. 설정 값은 포함하지 않는다.

## Heartbeat category

`-export=tagcount`일 때만 노드(관측 프로세스)마다 `kube_network_agent_v1alpha1` TagCountPack을 보낸다. 서비스 맵 화면은 이 행으로 "에이전트가 데이터를 보내고 있는지"와 버전을 판단한다.

| 항목 | 값 |
|---|---|
| category | `kube_network_agent_v1alpha1` |
| `Time` | 생성 시각을 **UTC 분 단위로 내림**한 ms |
| tag `schema` | `network.agent/v1alpha1` |
| tag `observer_node` | 노드 이름(`-node-name`, 1..253 출력 가능 ASCII) |
| tag `agent_version` | 빌드 버전(1..64 출력 가능 ASCII) |
| tag `cluster_id` | 토폴로지 cluster ID. **`-topology-summary`가 켜졌을 때만, 그리고 그때는 반드시** 있음 |
| field `started_at_ms` | 프로세스 시작 시각(ms) |
| field `uptime_ms` | 생성 시각 − 시작 시각(ms) |
| field `topology_summary`, `router_observer`, `pod_identity` | 기능 사용 여부 0/1 |
| field `queued`, `written`, `failed`, `dropped`, `pending` | 프로세스 시작 이후 누적 exporter 카운터(heartbeat 생성 직전 값) |
| field `heartbeat_record_count` | 항상 1 |

PID, 명령행, payload, IP는 넣지 않는다. 행 수는 엣지·Pod·요청 수와 무관하게 노드당 분당 하나로 제한된다.

## 전송 시점

- **첫 heartbeat는 수집기(eBPF) attach가 성공한 직후**에 큐에 넣는다. 이때 이미 종료 요청으로 context가 취소되었으면 보내지 않는다. exporter 생성 직후가 아니다. attach나 Pod informer 동기화에 실패해 재시작을 반복하는 Pod가 "전송 중"으로 보이지 않게 하기 위해서다. 첫 flow window보다는 먼저 큐에 들어간다.
- 이후 60초마다 하나씩 보낸다. `Time`이 분 단위로 내림되므로 노드당 분당 한 행이다(정확한 경계에서 같은 분에 두 행이 생기면 MAX/LAST 조회로 하나로 본다).
- 종료가 시작되면(signal/context 취소) 즉시 멈추고, 최종 drain 전에 heartbeat goroutine을 join한다. 따라서 drain 이후 heartbeat가 큐에 들어가지 않고 종료 시간은 기존 `-tagcount-drain-timeout` 안에서 끝난다.
- 다른 레코드와 같은 제한된 큐를 쓴다. 큐가 가득 차면 기다리지 않고 `dropped`로 센다. 재시도하지 않는다.
- 버전·노드 이름·cluster ID가 위 형식에 맞지 않으면 attach 전에 실행을 거부한다.

## 서버 해석

화면 API는 요청 종료 시각 전 5분 안에 이 category 행이 하나라도 있으면 `reporting`으로 보고, `observer_node`별 최신 행의 `agent_version`으로 버전을 묶는다. 계약 전체는 서비스 네트워킹 공유 계약(`network.agent/v1alpha1`)을 따른다.
