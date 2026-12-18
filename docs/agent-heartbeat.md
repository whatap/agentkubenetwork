# 에이전트 버전과 노드별 heartbeat

## 빌드 버전

- 버전은 `cmd/agentkubenetwork`의 `var version = "dev"`이며 링크 시 `-ldflags "-X main.version=<X.Y.Z>"`로 정한다.
- `Makefile`은 `VERSION`을 지정하지 않으면 `git describe --tags --always --dirty` 결과에서 맨 앞의 `v`를 뺀 값을 쓴다. 결과나 직접 지정한 값이 비어 있으면 `dev`를 쓴다. `build`와 `image-binaries` 모두 ASCII 영문자·숫자와 `+`, `.`, `-`, `_`만으로 이루어진 1바이트에서 64바이트 사이의 버전만 링크할 때 넘긴다(`image-binaries`는 `-s -w` 유지). 태그 `vX.Y.Z`에서 새로 clone해 빌드하면 `X.Y.Z`가 된다. 태그가 아닌 트리는 `0.1.0-7-g4fdb6c2-dirty` 같은 describe 문자열, git 정보가 없으면 `dev`다. `make VERSION=0.2.0 image-binaries`처럼 직접 지정할 수도 있다.
- `agentkubenetwork -version`은 stdout에 `agentkubenetwork <version>` 한 줄을 쓰고 종료 코드 0으로 끝난다. 다른 플래그·환경 변수 검증보다 먼저 응답하므로 설정이 잘못된 환경에서도 설치된 빌드를 확인할 수 있다.
- `-source=ebpf` 실행은 `-log-level`이 `info`/`debug`일 때 stderr에 `agentkubenetwork: starting version=<version>` 한 줄을 쓴다. 설정 값은 포함하지 않는다.

## Heartbeat category

`-export=tagcount`를 켜면 각 노드의 에이전트가 1분마다 `kube_network_agent_v1alpha1` 레코드를 보낸다. 이 레코드로 최근 보고 시각과 당시 버전을 확인할 수 있다. 지금도 수집기와 연결돼 있거나 트래픽을 정상적으로 수집한다는 뜻은 아니다.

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
| field `queued`, `written`, `failed`, `dropped`, `pending` | 이 보고를 큐에 넣기 직전의 전송 통계. `pending`은 아직 쓰기 결과가 정해지지 않은 건수이고 나머지는 시작 이후 누적 건수다. |
| field `heartbeat_record_count` | 항상 1 |

PID, 명령행, payload, IP는 넣지 않는다. 행 수는 엣지·Pod·요청 수와 무관하게 노드당 분당 하나로 제한된다.

## 전송 시점

- eBPF 연결과 수집 설정 검증을 모두 마친 뒤, 첫 이벤트를 읽기 전에 첫 보고를 큐에 넣는다. Pod 정보 동기화나 eBPF 연결에 실패한 경우, 토폴로지 요약을 내보내기에 큐가 너무 작은 경우, 시작 도중 이미 종료 요청을 받은 경우에는 첫 보고를 보내지 않는다.
- 이후 60초마다 하나씩 보낸다. `Time`이 분 단위로 내림되므로 노드당 분당 한 행이다(정확한 경계에서 같은 분에 두 행이 생기면 MAX/LAST 조회로 하나로 본다).
- 종료 요청을 받으면 주기 보고를 멈춘다. 보고 작업이 끝난 뒤에 전송 큐를 비우므로 그동안 새 보고가 추가되지 않는다. `-tagcount-drain-timeout`은 전송 큐를 비우는 대기 시간만 제한한다. 수집기 정리와 진단 로그 기록을 포함한 전체 종료 시간의 상한은 아니다.
- 다른 레코드와 같은 큐를 쓴다. 큐가 가득 차면 해당 보고를 버리고 `dropped`에 더한다. 이미 큐에 들어간 보고는 [다른 레코드와 같은 재접속 규칙](direct-tagcount.md)을 따른다.
- 버전·노드 이름·cluster ID가 위 형식에 맞지 않으면 attach 전에 실행을 거부한다.

## 서버 해석

화면 API에서 `reporting`은 조회 종료 시각 직전 5분 동안 보고가 있었다는 뜻이다. `observer_node`별로 최신 행의 `agent_version`을 사용한다. 조회 구간에 보고가 없다는 사실만으로 에이전트가 설치되지 않았다고 판단하지 않는다.
