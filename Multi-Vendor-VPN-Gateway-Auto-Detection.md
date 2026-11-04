# Multi-Vendor VPN Gateway Auto-Detection & Discovery
### 지능형 게이트웨이 시그니처 판별 및 터널 그룹 동적 탐색 아키텍처

본 문서는 **OpenConnectSg v0.1.3b** 에 도입된 **멀티 벤더 VPN 게이트웨이(Cisco AnyConnect vs Fortinet SSL-VPN) 시그니처 자동 판별 엔진** 과 **Cisco WebVPN 터널 그룹(`authgroup`) 동적 수집 메커니즘** 의 내부 구조 및 공학적 설계를 기술합니다.

---

## 1. Overview & Problem Definition

OpenConnect(`openconnect.exe`)는 단일 바이너리로 다양한 상용 방화벽 프로토콜(Cisco AnyConnect, Fortinet SSL-VPN, Juniper Pulse, PAN GlobalProtect, F5 BIG-IP 등)을 지원하는 강력한 멀티 프로토콜 VPN 클라이언트입니다.

그러나 각 벤더별 게이트웨이는 전송 계층 프로토콜, 핸드셰이크 규격 및 필수 구성 인자가 완전히 상이합니다:
* **Cisco AnyConnect (Firepower / ASA)**:
  - 프로토콜 지시어: `--protocol=anyconnect`
  - 세션 인증 방식: XML POST 및 WebVPN 쿠키 기반 핸드셰이크
  - 다중 프로필 관리: 터널 그룹(`--authgroup=<group>`) 선택 필수
  - 터널링 계층: CSTP (Cisco SSL Tunnel Protocol) 및 DTLS 자동 협상
* **Fortinet FortiGate SSL-VPN**:
  - 프로토콜 지시어: `--protocol=fortinet`
  - 세션 인증 방식: `/remote/logincheck` HTTP POST 엔드포인트
  - 특이사항: OpenConnect 구현상 DTLS 세션 협상 오류가 발생하므로 반드시 `--no-dtls` 강제 주입 필요

### 수작업 설정의 구조적 한계
사용자에게 방화벽 장비 벤더, 프로토콜 플래그, 터널 그룹명을 직접 확인하고 입력하도록 요구할 경우 다음과 같은 문제가 필연적으로 발생합니다:
1. **장비 오분류로 인한 연결 루프**: Cisco 장비에 Fortinet 프로토콜을 적용하면 `/remote/logincheck` 요청에 대해 `HTTP 307 Temporary Redirect`가 반복 발생하며 무한 루프에 빠짐.
2. **DTLS 비호환 장애**: Fortinet 게이트웨이에 DTLS가 활성화될 경우 세션 탈락(`Cookie was rejected by server; exiting.`) 발생.
3. **터널 그룹 미지정 인증 거부**: Cisco 방화벽에서 그룹이 미지정되면 `GROUP: [group1|group2]` 프롬프트 상태에서 프로세스가 대기하거나 인증 실패.

**OpenConnectSg** 는 사용자가 원격 주소(`FQDN` 또는 `IP`)와 포트만 입력하면, **네트워크 레벨에서 게이트웨이를 자체 프로빙하여 벤더를 100% 신뢰도로 자동 감지** 하고 최적의 설정을 생성하는 **"지능형 벤더 판별 엔진(Detect-VpnGateway)"** 을 구축했습니다.

---

## 2. Layered Signature Detection Engine

`Detect-VpnGateway` 엔진은 사용자의 추가 개입 없이 대상 엔드포인트(`https://<host>:<port>`)로 3단계 계층적 시그니처 프로빙을 수행합니다:

```mermaid
flowchart TD
    Start["원격 게이트웨이 주소 입력<br/>(https://host:port)"] --> Layer1

    subgraph Layer1 ["Layer 1: TLS X.509 Certificate Probe"]
        L1_Connect["TcpClient & SslStream 핸드셰이크"]
        L1_Cert["Subject / Issuer / SAN 추출"]
        L1_Check{"인증서 시그니처 검사"}
    end

    subgraph Layer2 ["Layer 2: HTTP Transport & Cookie Probe"]
        L2_Req["경량 HTTP GET 프로브 전송"]
        L2_Header["Set-Cookie / Location 헤더 검사"]
        L2_Check{"쿠키 & 리다이렉트 검사"}
    end

    subgraph Layer3 ["Layer 3: DOM & Script Payload Heuristics"]
        L3_Body["응답 본문(HTML/JS) 분석"]
        L3_Check{"스크립트 패턴 검사"}
    end

    Layer1 --> L1_Connect --> L1_Cert --> L1_Check
    L1_Check -- "OU=FortiGate / Fortinet" --> FortinetClass["Fortinet SSL-VPN 확정<br/>(Confidence: High)"]
    L1_Check -- "CN=firepower / cisco / asa" --> CiscoClass["Cisco AnyConnect 확정<br/>(Confidence: High)"]
    L1_Check -- "미식별 (일반 공인 인증서)" --> Layer2

    Layer2 --> L2_Req --> L2_Header --> L2_Check
    L2_Check -- "SVPNCOOKIE / /remote/login" --> FortinetClass
    L2_Check -- "webvpn* / +CSCOE+ / +CSCOT+" --> CiscoClass
    L2_Check -- "미식별" --> Layer3

    Layer3 --> L3_Body --> L3_Check
    L3_Check -- "top.location='/remote/login'" --> FortinetClass
    L3_Check -- "document.cookie='tg=...' / +CSCOE+" --> CiscoClass
    L3_Check -- "최종 미식별" --> GenericClass["Generic AnyConnect 기본값"]

    CiscoClass --> Discovery["Cisco Tunnel Group (AuthGroup) 동적 탐색"]
```

### 2.1 계층별 상세 탐색 메커니즘

| 검사 계층 | 탐색 대상 | **Cisco AnyConnect (Firepower/ASA)** | **Fortinet FortiGate SSL-VPN** |
| :--- | :--- | :--- | :--- |
| **Layer 1: TLS X.509** | Certificate Subject / Issuer | `CN=firepower`, `cisco`, `asa` | `OU=FortiGate`, `O=Fortinet`, `CN=FG...` |
| **Layer 2: HTTP Header** | `Set-Cookie` | `webvpn`, `samlPreauthSessionHash`, `acSamlv2Error`, `webvpnlogin=1` | `SVPNCOOKIE`, `SVPNNETWORKCOOKIE` |
| **Layer 2: Redirect** | `Location` Header | `+CSCOE+`, `+CSCOT+`, `+CSCOU+` | `/remote/login`, `/remote/logincheck` |
| **Layer 3: DOM Payload** | Response Body / JS | `document.cookie = "tg=..."`, `CSCOE` 포털 스크립트 | `top.location = "/remote/login";`, `sslvpn` |

---

## 3. Cisco Tunnel Group (`authgroup`) Dynamic Discovery

Cisco 방화벽은 게이트웨이 내부에 복수의 접속 그룹(`Tunnel Group` / `Connection Profile`)을 운영합니다. 올바른 그룹명을 지정하지 않으면 접속이 거부됩니다.

### 3.1 동적 질의 및 DOM 추출 아키텍처
게이트웨이가 Cisco로 분류되면, 엔진은 WebVPN 로그온 포털(`https://<host>:<port>/+CSCOE+/logon.html`)을 즉시 조회하여 현재 활성화된 터널 그룹 목록을 실시간으로 파싱합니다:

1. **포털 HTML 비동기 수신**:
   `Mozilla/5.0` 호환 User-Agent 헤더로 포털 DOM 구조를 안전하게 수신합니다.
2. **HTML Option 태그 정규식 파싱**:
   ```powershell
   $matches = [regex]::Matches($html, '<option[^>]*value="([^"]+)"[^>]*>([^<]+)</option>')
   ```
3. **HTML 엔티티 디코딩 및 정규화**:
   Cisco WebVPN은 그룹명의 특수기호(`_`, `-`, `&`)를 `&#x5F;`, `&#x2D;` 형태로 XML 인코딩하여 출력합니다.
   .NET 네이티브 `[System.Net.WebUtility]::HtmlDecode` 및 정규식 치환을 통해 사용자 친화적인 실제 그룹명 문자열로 정규화합니다.
4. **마법사 인터페이스 자동 연동**:
   수집된 터널 그룹(예: `Corporate_VPN`, `Engineering`, `General`)을 사용자에게 선택 목록으로 표시하고, 첫 번째 그룹을 기본 선택값으로 자동 제안합니다.

---

## 4. Protocol Formulation & DTLS Isolation

식별된 벤더 및 프로토콜에 따라 프로필 구성 파일(`openconnect.conf`)이 자동으로 최적화되어 생성됩니다:

### 4.1 Cisco AnyConnect 프로필 구성
```ini
protocol=anyconnect
server=https://198.51.100.50:443
user=user01
servercert=pin-sha256:Y4jIYcTq8t+OzLEB3u2hKwV887loQi2h56TVCu3SUI4=
authgroup=Corporate_VPN
```
* Cisco는 기본적으로 CSTP(TLS)와 DTLS를 표준 방식으로 교섭하므로 강제 옵션 없이 최적의 성능을 발휘합니다.

### 4.2 Fortinet SSL-VPN 프로필 구성
```ini
protocol=fortinet
server=https://203.0.113.10:10443
user=user01
servercert=pin-sha256:Z56WAZ0VEGnE0cdYAP6TD1csytcB7jCIe95X8WA1fSo=
no-dtls
```
* Fortinet의 경우 `openconnectsg connect`, `upgrade`, `service-run` 전 단계에서 자동으로 `no-dtls`가 누락되지 않도록 살균(Sanitize) 주입되어 세션 탈락을 방지합니다.

---

## 5. Single-Tunnel Enforcement (단일 터널 보장 원칙)

동시에 2개 이상의 VPN 터널을 구동하지 못하도록 통제하는 공학적 이유는 다음과 같습니다:

1. **라우팅 충돌 방지**: 각 게이트웨이가 서로 다른 서브넷 또는 기본 게이트웨이(`0.0.0.0/0`)를 푸시할 때 발생하는 라우팅 루프 및 패킷 블랙홀 원천 차단.
2. **DNS 누수(DNS Leak) 방지**: 인터페이스별 분할 DNS 설정 간의 우선순위 경합 차단.
3. **Wintun 가상 어댑터 보호**: Windows 상에서 단일 Wintun 인터페이스를 안전하게 공유하고 드라이버 충돌(0x102 타임아웃)을 방지.

`openconnectsg connect <target>` 호출 시, 엔진은 실행 중인 다른 세션을 선제적으로 탐색하여 `[1/2] Enforcing single-tunnel policy...`를 통해 기존 연결을 안전하게 종료한 후 새 연결을 수립합니다.

---

## 6. Verification and Diagnostic Commands

```powershell
# 1. 등록된 프로필의 벤더 및 연결 상태 확인 (PROTO 컬럼)
openconnectsg list

# 2. 특정 프로필의 벤더 프로토콜 및 AuthGroup 상세 조회
openconnectsg status 2

# 3. 신규 게이트웨이 추가 및 자동 감지 마법사 실행
openconnectsg setup
```
