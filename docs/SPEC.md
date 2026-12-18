# SINKMESH

**DNS SECURITY, FILTERING & THREAT INTELLIGENCE**  
**Technical Architecture and Implementation Specification**  
*Computer Networks Course Project*  
Version 1.0 | 18 December 2026  

**Implementation baseline:** Python + FastAPI + dnspython + React + SQLite + Tailscale Serve  
*Prepared as the authoritative build specification for the one-month implementation.*

---

## Document Control

| Property | Value |
| :--- | :--- |
| **Project name** | SINKMESH |
| **Document title** | Technical Architecture and Implementation Specification |
| **Version** | 1.0 |
| **Date** | 18 December 2026 |
| **Document purpose** | Define the buildable system architecture, protocols, components, data model, implementation algorithms, deployment and verification plan. |
| **Intended audience** | Project team, Computer Networks instructor/evaluator, and technical reviewers. |
| **Implementation scope** | Single-host DNS filtering service, opt-in browser DoH clients, private tailnet access, web dashboard, DNS anomaly detection and policy simulation. |

### How to Use This Document
Treat this document as the engineering baseline. Implement the system in the order specified in Section 15. If time becomes constrained, preserve the Minimum Demonstrable Product (MDP) in Section 16 and defer only items explicitly marked as stretch work. The project does not require control of the university router or participation by non-consenting devices.

---

## Contents
1. [Project definition and system boundaries](#1-project-definition-and-system-boundaries)
2. [Requirements and acceptance criteria](#2-requirements-and-acceptance-criteria)
3. [Architecture overview](#3-architecture-overview)
4. [Network deployment and Eduroam operating model](#4-network-deployment-and-eduroam-operating-model)
5. [DNS-over-HTTPS protocol implementation](#5-dns-over-https-protocol-implementation)
6. [DNS resolver and sinkhole engine](#6-dns-resolver-and-sinkhole-engine)
7. [Policy engine and rule semantics](#7-policy-engine-and-rule-semantics)
8. [CNAME chain inspection](#8-cname-chain-inspection)
9. [DNS cache design](#9-dns-cache-design)
10. [Client identity, authentication and device management](#10-client-identity-authentication-and-device-management)
11. [Behavioural DNS detection engine](#11-behavioural-dns-detection-engine)
12. [Policy Time Machine: shadow mode and replay](#12-policy-time-machine-shadow-mode-and-replay)
13. [Web dashboard and management API](#13-web-dashboard-and-management-api)
14. [Database schema and event model](#14-database-schema-and-event-model)
15. [Repository structure and implementation sequence](#15-repository-structure-and-implementation-sequence)
16. [Deployment, configuration and runbook](#16-deployment-configuration-and-runbook)
17. [Testing and validation strategy](#17-testing-and-validation-strategy)
18. [Security, privacy and operational safeguards](#18-security-privacy-and-operational-safeguards)
19. [Failure handling and known limitations](#19-failure-handling-and-known-limitations)
20. [Demonstration plan and evaluation metrics](#20-demonstration-plan-and-evaluation-metrics)
21. [Four-week delivery schedule](#21-four-week-delivery-schedule)
22. [References and protocol resources](#22-references-and-protocol-resources)
- [Appendix A. Implementation decisions checklist](#appendix-a-implementation-decisions-checklist)
- [Appendix B. Final pre-demo checklist](#appendix-b-final-pre-demo-checklist)

---

## 1. Project definition and system boundaries

### 1.1 Project objective
SINKMESH is a consent-based, multi-device DNS security service. It provides browser-level DNS filtering through DNS-over-HTTPS (DoH), identifies each enrolled client, applies centrally managed domain policies, records DNS decisions, detects unusual DNS behaviour, and lets an administrator evaluate policy changes without disrupting live requests.

The deployment is deliberately independent of the classroom router. The host laptop runs the resolver locally. Participating client devices install and connect to the approved private overlay client, then configure a browser to use SINKMESH as its custom DoH provider. Tailscale Serve provides private HTTPS access to the local FastAPI service. This path is used only if university policy and the network permit it.

### 1.2 Core outcomes
- Perform real DNS message parsing, forwarding and response construction using the DNS wire format.
- Block selected domain lookups by returning configurable sinkhole answers, including `0.0.0.0` for `A` and `::` for `AAAA`.
- Identify and manage individual participating clients using per-client credentials.
- Provide event-level visibility into allowed, blocked, cached, failed and suspicious queries.
- Detect anomalous query patterns using explainable statistical features and a rolling time window.
- Compare a proposed policy against live or historical query events without applying the proposed policy to actual DNS responses.
- Demonstrate the complete request path across multiple devices while avoiding router-level changes and non-consensual traffic interception.

### 1.3 In-scope features

| Feature | Implementation commitment | Delivery tier |
| :--- | :--- | :--- |
| DNS-over-HTTPS ingress | RFC 8484-compatible GET and POST, binary DNS messages | Core |
| DNS forwarding | Configured upstream DoH endpoint using HTTPS POST | Core |
| Sinkhole responses | `A=0.0.0.0`; `AAAA=::`; configurable NODATA/NXDOMAIN for other types | Core |
| Policy engine | Global and client-specific exact/suffix rules, versions and expiry | Core |
| Device management | Enrollment, unique token, profile, revocation and last-seen | Core |
| Event logging | Query metadata, decision, reason, cache status and latency | Core |
| DNS behaviour radar | Entropy, label length, unique-name ratio, NXDOMAIN ratio and request rate | Core |
| Policy shadow/replay | Evaluate a proposed version without changing live decisions | Core |
| Web dashboard | Overview, events, clients, alerts and policy laboratory | Core |
| CNAME inspection | Check aliases in upstream answer section against active policy | Stretch / target if time permits |
| Temporary exceptions | Client-scoped allow rule with automatic expiry | Core-lite |
| Zeek/PCAP ingestion | Import external DNS logs into offline analysis | Optional post-project |

### 1.4 Explicit non-goals
- Changing, replacing or configuring the Eduroam router, DHCP server, campus DNS servers or network access controls.
- Intercepting, redirecting, monitoring or filtering DNS traffic belonging to users who have not enrolled and configured a client.
- Acting as a public recursive DNS resolver or exposing an unauthenticated DoH endpoint to the internet.
- Providing device-wide filtering for all applications. The initial client integration is browser-level DoH only.
- Claiming that statistical anomaly scores prove infection, malware presence or DNS tunnelling.
- Implementing iterative recursion, DNS zone hosting, DNSSEC validation, a distributed database or a multi-node consensus system.

### 1.5 Operating assumptions

| Assumption | Engineering consequence |
| :--- | :--- |
| Each demo client is controlled by a project participant. | Install the overlay client and configure custom DoH only on those devices. |
| The server has outbound HTTPS access to an upstream DoH service. | Resolver health check must validate the configured upstream endpoint. |
| The university may restrict VPN/overlay traffic. | Tailscale connectivity is a deployment condition, not a guaranteed capability. |
| The host laptop remains powered and connected during the demo. | One host is a single point of failure; no high availability is claimed. |
| The browser supports custom DoH configuration. | Chrome/Chromium is the primary demonstrator; other browsers require individual validation. |
| Only a small lab workload is expected. | SQLite and in-memory cache/window state are sufficient for the one-month build. |

> **Scope clarification:** SINKMESH is a forwarding DNS security resolver: it receives a client DNS query, evaluates local policies, and forwards permitted requests to a configured upstream DoH resolver. It is not a full iterative recursive resolver or a replacement for the university DNS infrastructure.

---

## 2. Requirements and acceptance criteria

### 2.1 Functional requirements

| ID | Requirement | Acceptance test |
| :--- | :--- | :--- |
| **FR-01** | Accept DoH over HTTPS using GET and POST. | Both methods return a valid `application/dns-message` response for a valid query. |
| **FR-02** | Reject malformed or unsupported DNS messages safely. | Malformed wire data returns HTTP 400; unsupported opcode is rejected or receives a safe DNS error. |
| **FR-03** | Authenticate each DoH request to an enrolled client. | Valid token maps to the correct client; invalid/revoked token is denied. |
| **FR-04** | Apply active DNS policy before consulting cache. | A newly blocked domain is blocked even if a previous upstream answer is cached. |
| **FR-05** | Return null IPs for blocked A/AAAA records. | `A` returns `0.0.0.0`; `AAAA` returns `::`; answer owner matches original QNAME. |
| **FR-06** | Forward permitted requests to upstream DoH. | An allowed domain returns a valid upstream response or controlled `SERVFAIL` on failure. |
| **FR-07** | Record every completed decision. | Each accepted DNS query creates an event with client, name, type, decision and latency. |
| **FR-08** | Display devices and live DNS activity. | Dashboard displays connected clients and updates event feed by polling. |
| **FR-09** | Produce explainable anomaly alerts. | Synthetic high-entropy/high-rate traffic produces an alert with feature evidence. |
| **FR-10** | Support policy shadow evaluation. | Candidate policy is evaluated but does not alter actual live response. |
| **FR-11** | Support deterministic historical replay. | Stored event records can be re-evaluated against a selected policy version. |
| **FR-12** | Allow an administrator to revoke a client. | Subsequent queries using its token are rejected. |
| **FR-13** | Support temporary scoped exceptions. | An expired exception no longer influences policy matching. |

### 2.2 Non-functional requirements

| Area | Requirement / target |
| :--- | :--- |
| **Availability** | The resolver should start and recover cleanly after a normal process restart. No multi-host availability claim. |
| **Response time** | Measure local cache, upstream and full request latency. Target cached response processing below 30 ms on the host; report measured results rather than claiming a guarantee. |
| **Capacity** | Support a small class demo with at least 3 concurrent browser clients and synthetic bursts controlled by the test generator. |
| **Security** | All remote client traffic arrives over HTTPS and a private tailnet. No public listener or open resolver. |
| **Privacy** | Store queried domain and decision metadata only; do not store page URLs, browsing content or raw user traffic. |
| **Maintainability** | Separate ingress, resolver, policy, intelligence, persistence and UI modules. |
| **Portability** | Backend runs on Windows 11 or Linux with Python 3.12+; frontend runs as a static build. |
| **Testability** | Policy, DNS response, cache, anomaly scoring and replay logic have automated unit tests. |

### 2.3 Definition of done
- A participating browser sends a real DoH query to the host laptop through the private service path.
- One allowed A/AAAA lookup succeeds via upstream forwarding.
- One blocked `A` query returns `0.0.0.0` and one blocked `AAAA` query returns `::`.
- The dashboard attributes each query to the correct enrolled client.
- The anomaly simulator triggers an explainable alert using reserved test domains.
- A candidate policy can be shadow-tested or replayed without changing live responses.
- All network tests are performed on approved devices and networks; the fallback hotspot/LAN test is fully repeatable.

---

## 3. Architecture overview

### 3.1 Logical architecture

```mermaid
flowchart LR
    A["Opt-in clients<br/>Browser DoH"] --> B["Private HTTPS<br/>Tailscale Serve<br/>FastAPI ingress"]
    B --> C["DNS data plane<br/>Parse + policy<br/>Cache + upstream<br/>CNAME + response"]
    C --> D["Control + intelligence<br/>SQLite event store<br/>Dashboard + alerts<br/>Policy replay"]
```
*Figure 1. Logical components and the separation between the DNS data plane, security intelligence and control plane.*

The system is split into a data plane and a control plane. The data plane is the latency-sensitive path for DNS messages: authenticate, parse, decide, cache/forward, inspect and answer. The control plane manages clients, rules, policy versions, alerts and simulations. The intelligence engine consumes compact DNS event records and updates behavioural windows; it must not block the DNS request path with expensive model training or external lookups.

### 3.2 Component responsibilities

| Component | Responsibility | Input -> output |
| :--- | :--- | :--- |
| **Tailscale Serve** | Private HTTPS entry point and reverse proxy to loopback FastAPI. | Tailnet HTTPS -> local HTTP request. |
| **DoH adapter** | Implements RFC 8484 HTTP binding and validates request size/content type. | HTTP GET/POST -> raw DNS wire bytes. |
| **Client authenticator** | Maps token to client record; checks active/revoked state and rate limits. | Path token -> client identity or deny. |
| **DNS parser** | Parses wire message and enforces supported query envelope. | Bytes -> DNS message/QNAME/QTYPE. |
| **Policy evaluator** | Applies immutable active policy snapshot, client scope and expiry. | Client + question -> ALLOW/BLOCK + reason. |
| **TTL cache** | Stores eligible successful upstream answers. | Canonical query key -> response copy / miss. |
| **Upstream client** | Sends DNS message to configured upstream resolver over HTTPS. | DNS wire bytes -> upstream DNS response. |
| **CNAME inspector** | Checks aliases in the returned answer section against current policy. | DNS response -> unchanged or sinkhole decision. |
| **Event recorder** | Persists query outcome and latency metadata. | Decision context -> `query_events` row. |
| **Anomaly detector** | Maintains rolling per-client counters and produces risk explanations. | DNS event -> feature vector and alert. |
| **Policy replay engine** | Evaluates old query metadata against candidate rules. | Historical events + version -> impact report. |
| **React dashboard** | Renders operational and security views. | REST API JSON -> interface. |

### 3.3 Main data flow

```mermaid
flowchart TD
    A["Receive HTTPS DoH request<br/>Authenticate client + validate HTTP"] --> B["Parse DNS wire message<br/>Normalize QNAME and QTYPE"]
    B --> C["Evaluate active client/global policy"]
    C --> D{"Blocked?"}
    D -- yes --> E["Build sinkhole answer<br/>A = 0.0.0.0 | AAAA = ::"]
    D -- no --> F["Cache lookup -> upstream DoH on miss<br/>Inspect response and CNAME chain"]
    E --> G["Record decision + update anomaly window"]
    F --> G
    G --> H["Return application/dns-message response"]
```
*Figure 2. The resolver decision path. Policy checks intentionally precede cache lookup; CNAME checks are performed on both cached and fresh upstream responses.*

### 3.4 Request sequence

```mermaid
flowchart LR
    B["Browser<br/>custom DoH provider"] --> TC["Tailscale client<br/>private overlay"]
    TC --> TS["Tailscale Serve<br/>private HTTPS proxy"]
    TS -- "3. HTTPS reverse proxy" --> FA["FastAPI DoH route<br/>client auth + DNS parser"]
    FA --> PC["Policy + cache<br/>CNAME inspection"]
    PC --> UP["Upstream DoH<br/>resolver (cache miss)"]
    UP --> PC
    PC -- "6. decision + metrics" --> DB["SQLite event store + anomaly window"]
    FA -. "7. DNS response" .-> B
```
*Figure 3. End-to-end message sequence for one browser DNS lookup.*

### 3.5 Design rule: one source of truth
Every accepted DNS request must pass through the same policy evaluator and produce one canonical event record. The dashboard, anomaly detector and policy replay system must derive their information from these records rather than maintaining separate, inconsistent representations of DNS activity. The simulator must send DNS requests through the resolver; it must not write pretend query rows directly into the database.

---

## 4. Network deployment and Eduroam operating model

### 4.1 Deployment topology

```mermaid
flowchart LR
    subgraph Net["Approved test network (e.g., Eduroam only with permission)"]
        CA["Client A<br/>Browser with custom DoH<br/>Tailscale connected"]
        CB["Client B<br/>Browser with custom DoH<br/>Tailscale connected"]
        Host["Host laptop<br/>FastAPI + DNS engine<br/>SQLite + React dashboard"]
    end

    subgraph Tailnet["Private tailnet transport"]
        DERP["DERP fallback<br/>if direct path fails<br/>(if network permits)"]
        TS["Tailscale Serve<br/>private HTTPS + TLS"]
    end

    UP["Approved upstream DoH<br/>resolver"]

    CA -. "possible relay path" .-> DERP
    CB -. "possible relay path" .-> DERP
    DERP -.-> TS
    CA -- "HTTPS / DoH" --> TS
    CB -- "HTTPS / DoH" --> TS
    TS -- "reverse proxy to 127.0.0.1:8000" --> Host
    Host -- "HTTPS / DNS message" --> UP
```
*Figure 4. Private multi-device topology. A direct path or a Tailscale DERP relay may be selected by Tailscale; neither path is guaranteed to be permitted on Eduroam.*

### 4.2 Why the design does not require router control
Traditional network-wide sinkholing normally requires a network administrator to change DHCP-provided DNS, deploy a resolver reachable by all clients, or configure network-level redirection. SINKMESH does none of these. Each participant explicitly installs the overlay client, joins the authorized tailnet and configures a browser-specific custom DoH URI. Only those configured browser requests are sent to SINKMESH. The classroom router continues to operate normally.

### 4.3 Private transport with Tailscale Serve
- Tailscale must be installed and authenticated on the host laptop and every participating client device.
- The tailnet administrator must enable HTTPS certificates and define access controls that admit only the host and intended demo clients.
- FastAPI must listen on `127.0.0.1:8000` only. Do not bind it to `0.0.0.0` for the campus demo.
- Tailscale Serve proxies HTTPS requests from the tailnet to the loopback FastAPI service and supplies a tailnet HTTPS name.
- Tailscale Serve identity headers may be used for administrator attribution, but DNS client identity is still determined by the individual client token.
- Tailscale direct paths may use UDP; when direct connectivity fails, DERP may relay encrypted WireGuard packets. If the campus network blocks the required outbound paths, the connection can fail.

> **Critical campus-network boundary:** Tailscale Serve is not a way to bypass a university network prohibition. Get permission before using an overlay on Eduroam. If the overlay is blocked or not approved, switch to the controlled hotspot or private LAN demonstration. Do not keep changing ports, tunnels or transports to evade the restriction.

### 4.4 Tailscale Serve setup
On the host laptop, start the backend on loopback and verify it locally first. Then use the current Tailscale CLI syntax for the installed client version; current documentation shows a local service can be exposed by serving its port (for example, port 8000). The command and interactive prompts can vary with client version, so confirm the installed CLI help instead of copying an old command blindly.

```bash
# Terminal 1: start the backend locally
uvicorn backend.main:app --host 127.0.0.1 --port 8000

# Terminal 2: expose that local port privately to the tailnet
# Follow the current CLI prompts and confirm HTTPS is enabled.
tailscale serve 8000

# Confirm the service URL shown by the CLI, for example:
# https://<host>.<tailnet>.ts.net

# Local health check
curl http://127.0.0.1:8000/api/v1/health
```

The final Serve configuration must be private to the tailnet. Do not use Tailscale Funnel for the project endpoint. Funnel is intended for public exposure and is outside the recommended design. The host application remains bound to loopback so the backend cannot be reached directly from the campus LAN.

### 4.5 Client setup
1. Install the approved Tailscale client on the participant device and sign it into the project tailnet using an authorized account.
2. Verify that the device can open the host Serve URL in a browser. The browser must show a valid HTTPS certificate and the SINKMESH dashboard or health response.
3. Enroll the device in the SINKMESH dashboard. The administrator assigns a descriptive label such as `Client-A` or `Demo-Laptop-02` and generates a one-time client URL/token.
4. Configure the participant browser to use the exact custom DoH URI displayed by SINKMESH. Use Chrome/Chromium as the primary demo client because its custom URI template behaviour is documented: a template containing the `dns` variable triggers GET; without it, Chromium uses POST.
5. Open a normal test domain and confirm a DNS event appears for the correct client. Then query a blocked lab domain and verify the sinkhole response.
6. After the demonstration, restore the browser DNS setting and optionally revoke the device token.

### 4.6 DNS endpoint hostname bootstrap
The browser must resolve the DoH server hostname before it can send queries to that hostname. Therefore, the host tailnet name must already resolve through the device DNS configuration (typically using Tailscale MagicDNS or the approved local resolver path). Verify name resolution before configuring browser DoH. Do not configure the DoH endpoint hostname to depend exclusively on SINKMESH itself, as that would create a bootstrap loop.

### 4.7 Eduroam fallback plan

| Condition | Action |
| :--- | :--- |
| Tailscale is approved and works on Eduroam. | Run the intended private tailnet demo with two or more enrolled clients. |
| Tailscale is permitted but direct connections fail. | Allow the Tailscale client to select its normal relay path if the required relay connectivity is permitted. |
| Tailscale is blocked or prohibited. | Use a personal hotspot or a controlled private LAN with the same host and client architecture. |
| Browser custom DoH is disabled by policy. | Use the Python DoH test client against the endpoint for protocol demonstration; do not alter managed browser policy. |
| One client fails during the live demo. | Use the built-in simulator and a second prepared client; show the client event path and logs. |

---

## 5. DNS-over-HTTPS protocol implementation

### 5.1 Protocol contract
SINKMESH implements the DNS-over-HTTPS HTTP mapping in RFC 8484. The endpoint accepts one DNS query message per HTTP request and returns the DNS response as the body of an HTTPS response with media type `application/dns-message`. Both GET and POST are required for interoperability.

| Property | POST | GET |
| :--- | :--- | :--- |
| **Path** | `/doh/{token}/dns-query` | `/doh/{token}/dns-query` |
| **DNS message location** | Raw body bytes | `dns` query parameter encoded using unpadded base64url |
| **Content-Type** | `application/dns-message` | Not required for request body |
| **Accept** | `application/dns-message` | `application/dns-message` |
| **Browser configuration** | URI template with no variables for Chromium POST mode | URI template with `{?dns}` variable for Chromium GET mode |
| **Response** | `application/dns-message` | `application/dns-message` |

### 5.2 HTTP validation rules

| Check | Required handling |
| :--- | :--- |
| **Method** | Accept GET and POST only; reject other methods with HTTP 405. |
| **Path token** | Resolve token to a non-revoked client before processing DNS data. |
| **POST content type** | Require `application/dns-message`, allowing optional charset parameters only if parsed safely. |
| **GET query parameter** | Require exactly one `dns` parameter; base64url-decode with strict validation. |
| **Message length** | Reject messages shorter than the DNS header (12 bytes) and cap inbound payload at 4 KiB for the project. |
| **DNS parsing** | Parse with `dnspython`; reject malformed wire format. |
| **Opcode** | Support standard `QUERY` only. Do not support `UPDATE`, `AXFR`, `IXFR` or other administrative operations. |
| **Question count** | Require exactly one question for the first release. |
| **HTTP response** | Return DNS wire bytes with `Content-Type: application/dns-message` and `Cache-Control: no-store`. |
| **Logging** | Never log the full token or the raw request path containing the token. |

### 5.3 GET base64url decoding

```python
import base64

def decode_doh_get_parameter(value: str) -> bytes:
    if not value or len(value) > 6000:
        raise ValueError("missing or oversized dns parameter")
    # RFC 8484 uses base64url. Padding may be omitted.
    padded = value + ("=" * (-len(value) % 4))
    return base64.b64decode(padded, altchars=b"-_", validate=True)
```

### 5.4 FastAPI route implementation
The following is the intended route-level implementation contract. Application services such as token authentication, rate limiting, resolver processing and event persistence are injected as dependencies; they must not be embedded as ad-hoc logic inside the route.

```python
from fastapi import FastAPI, Request, HTTPException, Response
import base64
import dns.message
import dns.opcode
import dns.exception

app = FastAPI()
MAX_QUERY_BYTES = 4096
DOH_MEDIA_TYPE = "application/dns-message"

@app.api_route("/doh/{token}/dns-query", methods=["GET", "POST"])
async def doh_query(token: str, request: Request):
    client = await client_auth.authenticate(token)
    if client is None or client.status != "active":
        raise HTTPException(status_code=401, detail="invalid client")

    if request.method == "POST":
        content_type = request.headers.get("content-type", "").split(";")[0].lower()
        if content_type != DOH_MEDIA_TYPE:
            raise HTTPException(status_code=415, detail="expected application/dns-message")
        wire = await request.body()
    else:
        encoded = request.query_params.get("dns")
        if not encoded:
            raise HTTPException(status_code=400, detail="missing dns parameter")
        try:
            padded = encoded + ("=" * (-len(encoded) % 4))
            wire = base64.b64decode(padded, altchars=b"-_", validate=True)
        except Exception:
            raise HTTPException(status_code=400, detail="invalid base64url dns parameter")

    if not 12 <= len(wire) <= MAX_QUERY_BYTES:
        raise HTTPException(status_code=400, detail="invalid DNS message size")

    try:
        query = dns.message.from_wire(wire, ignore_trailing=False)
    except dns.exception.DNSException:
        raise HTTPException(status_code=400, detail="malformed DNS message")

    if query.opcode() != dns.opcode.QUERY or len(query.question) != 1:
        raise HTTPException(status_code=400, detail="unsupported DNS query")

    # Preserve the DoH response shape under load: valid DNS SERVFAIL over HTTP 200.
    if not await rate_limiter.allow(client.id):
        response_wire = await resolver.record_rate_limited_and_build_servfail(query, client)
        return Response(content=response_wire, media_type=DOH_MEDIA_TYPE,
                        headers={"Cache-Control": "no-store"})

    response_wire = await resolver.handle_query(query, client)
    return Response(
        content=response_wire,
        media_type=DOH_MEDIA_TYPE,
        headers={"Cache-Control": "no-store"},
    )
```

### 5.5 DNS message constraints
- Use the original DNS message bytes as the upstream DoH POST body. Do not convert DNS data into JSON or text.
- Preserve the original question name, type and class in the response.
- For upstream responses, verify the HTTP status, content type, payload length and that the payload parses as a DNS response.
- Use a bounded HTTP client timeout (initially 2.5 seconds) and a small connection pool appropriate to the demo.
- If upstream forwarding fails, produce a DNS `SERVFAIL` response from the original query and record the failure. Do not fabricate a successful answer.
- Clear the `AD` (Authenticated Data) flag on locally synthesized or modified answers. SINKMESH does not perform DNSSEC validation and must not claim that a modified answer is DNSSEC-authenticated.

---

## 6. DNS resolver and sinkhole engine

### 6.1 Resolver algorithm
1. Receive a validated DNS query and authenticated client identity.
2. Extract the single question: canonical QNAME, QTYPE and QCLASS.
3. Read the active immutable policy snapshot and evaluate the requested name for that client.
4. If blocked, construct a sinkhole response immediately. Do not consult the positive cache or upstream resolver.
5. If allowed, check the positive cache using the complete normalized query key.
6. On cache miss, forward the original DNS wire message to the configured upstream DoH resolver.
7. Validate the upstream response and inspect any CNAME aliases in its answer section.
8. If an alias is blocked, replace the upstream answer with a local sinkhole response for the original question.
9. Otherwise, cache eligible positive answers and return the upstream DNS response.
10. Record the final decision, response code, reason, cache status and timing; feed the event to the anomaly detector.

### 6.2 Sinkhole response semantics

| Original query type | Blocked response | Reason |
| :--- | :--- | :--- |
| `A` (type 1) | `NOERROR` with `A` answer `0.0.0.0` | IPv4 null-address sinkhole mode. |
| `AAAA` (type 28) | `NOERROR` with `AAAA` answer `::` | IPv6 unspecified/null-address sinkhole mode. |
| Other types (`MX`, `TXT`, `SRV`, `HTTPS`/`SVCB`, etc.) | `NOERROR` with no answer (`NODATA`) by default | Avoid generating an invalid address record for a non-address question. |
| Optional strict mode | `NXDOMAIN` with no answer | Can be enabled as a policy setting, but is not the default demo mode. |

### 6.3 Response construction

```python
import dns.flags
import dns.message
import dns.rdatatype
import dns.rrset
import dns.rcode

SINKHOLE_TTL = 60

def build_sinkhole_response(query, matched_domain: str):
    response = dns.message.make_response(query)
    response.flags |= dns.flags.RA
    response.flags &= ~dns.flags.AD
    response.set_rcode(dns.rcode.NOERROR)

    q = query.question[0]
    if q.rdtype == dns.rdatatype.A:
        response.answer.append(dns.rrset.from_text(
            q.name, SINKHOLE_TTL, q.rdclass, dns.rdatatype.A, "0.0.0.0"
        ))
    elif q.rdtype == dns.rdatatype.AAAA:
        response.answer.append(dns.rrset.from_text(
            q.name, SINKHOLE_TTL, q.rdclass, dns.rdatatype.AAAA, "::"
        ))
    # For non-address types, leave answer empty (NODATA).
    # The original question section is retained by make_response().
    return response
```

The implementation should use the original question name as the owner name in the synthetic address RRset. It should not return an unrelated block-page address. The TTL is deliberately short (60 seconds) so temporary policy changes are reflected quickly. A future version may support a configurable sinkhole address or local informational landing page, but that is not required.

### 6.4 Response flags and DNSSEC handling
- The `QR` response bit is set by `dnspython` response construction.
- `RA` is set because the service provides recursive-resolution capability by forwarding to an upstream resolver.
- `AA` is not set: SINKMESH is not authoritative for public names.
- `AD` is cleared on synthesized or modified responses because this project does not validate DNSSEC signatures.
- If a DNSSEC-sensitive query contains `DO=1`, the service may forward it upstream, but any locally modified response remains explicitly not authenticated. Document this limitation in the presentation.

### 6.5 Error behaviour

| Failure | DNS/HTTP behaviour | Event outcome |
| :--- | :--- | :--- |
| Invalid HTTP media type | HTTP 415 | Rejected before DNS processing. |
| Invalid DNS wire bytes | HTTP 400 | No normal DNS event; increment malformed-request metric. |
| Unknown/revoked token | HTTP 401 | Authentication failure metric; do not reveal which token failed. |
| Rate limit exceeded | HTTP 200 with DNS `SERVFAIL` | Do not forward; record `RATE_LIMITED` while preserving a valid DoH DNS response. |
| Upstream timeout/5xx | DNS `SERVFAIL` response over HTTP 200 | `Decision=ERROR`, `reason=UPSTREAM_TIMEOUT` or `UPSTREAM_FAILURE`. |
| Malformed upstream DNS response | DNS `SERVFAIL` response | `Decision=ERROR`, `reason=UPSTREAM_INVALID_RESPONSE`. |
| Database write failure | DNS answer still returned where safe; report persistence degradation | Health endpoint reports degraded storage. Avoid turning a valid DNS query into data loss silently. |

---

## 7. Policy engine and rule semantics

### 7.1 Policy model
Policies are stored as immutable versions. An administrator edits a draft, validates it, and activates it as a new version. Each DNS event records the active version ID. This makes query decisions reproducible and enables historical policy replay.

### 7.2 Rule fields

| Field | Meaning / example |
| :--- | :--- |
| `domain` | Canonical name, e.g. `tracker.example.test.` |
| `match_type` | `exact` or `suffix`. Suffix means the name itself and all subdomains at a label boundary. |
| `action` | `allow` or `block`. |
| `category` | `ads`, `tracker`, `malware-lab`, `custom`, `exception`. |
| `client_id` | Null for a global rule; otherwise applies only to a specific enrolled client. |
| `priority` | Administrator-assigned integer used after client-scope and match-specificity checks. |
| `expires_at` | Optional UTC timestamp for temporary rules; expired rules are ignored. |
| `reason` | Human-readable rationale displayed in event details. |

### 7.3 Domain normalization and matching
Normalize all incoming QNAMEs to a canonical absolute DNS name: lowercase textual form, trailing dot, and a consistent IDNA representation. Store policy domains in the same form. Avoid naive string matching such as `endswith("example.com")`, because it can incorrectly match `notexample.com`. Use DNS label-aware suffix matching.

```python
def domain_matches(qname, rule_name, match_type):
    # qname and rule_name are canonical dns.name.Name values.
    if match_type == "exact":
        return qname == rule_name
    if match_type == "suffix":
        # Includes the rule apex and true label-boundary subdomains.
        return qname == rule_name or qname.is_subdomain(rule_name)
    return False
```

### 7.4 Deterministic precedence
When several rules match, choose exactly one using this order:
1. Discard disabled and expired rules.
2. Discard rules whose client scope does not match the authenticated client (unless the rule is global).
3. Prefer a client-specific rule over a global rule when both match the same domain specificity.
4. Prefer the most specific domain match: exact name first, then the suffix with the greatest number of labels.
5. For rules with the same scope and specificity, use the higher numeric priority.
6. If all prior fields tie, deny wins over allow. This makes the final decision deterministic and fail-safe.

> **Temporary exceptions:** An exception is an ordinary `allow` rule with a `client_id`, an explicit reason and an `expires_at` value. It should be scoped to the narrowest possible FQDN and short duration. The system must not create an unbounded global allow exception from a dashboard shortcut.

### 7.5 Policy profiles

| Profile | Exact behaviour |
| :--- | :--- |
| **Observe** | No domain is blocked by category policy; all queries are logged and analysed. Explicit administrative deny rules may still apply. |
| **Balanced** | Applies the active global blocklist and client-specific overrides. |
| **Strict** | Applies the Balanced rules plus additional categories explicitly enabled in the profile. |
| **Quarantined** | Blocks all external names except a small explicit allowlist such as the demo health/test domains. This is a manually activated demo function, not automatic anomaly response. |

### 7.6 Policy engine return object

```python
PolicyDecision(
    action="BLOCK",                 # ALLOW or BLOCK
    reason_code="MATCHED_BLOCK_RULE",
    matched_rule_id="rule-uuid",
    matched_domain="tracker.example.test.",
    category="tracker",
    policy_version_id=4,
    decision_source="client_rule"   # client_rule / global_rule / default
)
```

### 7.7 Seeded demonstration rules

| Domain | Rule | Purpose |
| :--- | :--- | :--- |
| `ads.lab.test.` | `BLOCK` suffix | Demonstrate normal sinkhole behaviour. |
| `tracker.lab.test.` | `BLOCK` suffix | Demonstrate category and rule explanation. |
| `allow.lab.test.` | `ALLOW` exact for Client-A | Demonstrate client-specific allow precedence. |
| `temp.allow.lab.test.` | `ALLOW` exact; expires in 10 minutes | Demonstrate expiring exception. |
| `example.com.` | `ALLOW`/default | Safe public example domain for allowed resolution tests. |

All `.test` names are reserved for testing and should not resolve to real public services. For normal internet resolution demonstrations, use a benign test domain such as `example.com` or another domain explicitly approved for the demonstration.

---

## 8. CNAME chain inspection

### 8.1 Purpose and scope
A DNS response for an `A` or `AAAA` query can contain one or more CNAME aliases before the final address record. SINKMESH checks aliases in the upstream Answer section so a blocked alias can be identified even when the original queried name is not itself present in the block rules.

### 8.2 Implementation procedure
1. Parse the upstream DNS response and inspect only the Answer section for CNAME RRsets.
2. Build a canonical mapping from each CNAME owner name to its target name.
3. Start at the original QNAME and follow the CNAME mapping for at most 10 alias hops; maintain a visited set to prevent loops.
4. Evaluate each alias target against the same active client policy snapshot used for the original query.
5. If any alias target is blocked, replace the original A/AAAA answer with a sinkhole response whose owner is the original QNAME. Store `reason=CNAME_TARGET_BLOCKED` and the matched alias in event metadata.
6. If no alias is blocked, return the upstream response unchanged and cache it if it meets cache criteria.

### 8.3 Limitations and safety
- The first implementation inspects aliases present in the returned Answer section. It does not recursively chase arbitrary aliases using multiple extra upstream queries.
- Only the original A/AAAA question receives a null-address response. If the client directly asks for a CNAME record and its target is blocked, return the configured blocked/NODATA behaviour and record the alias decision.
- Never follow more than 10 aliases. A repeated name indicates a cycle or malformed chain and should be logged as an invalid response.
- Run CNAME inspection on both cache hits and fresh upstream responses so a newly introduced block rule can affect cached aliases.

---

## 9. DNS cache design

### 9.1 Cache policy
The cache stores only eligible successful upstream DNS responses. It does not store blocked synthetic responses, `SERVFAIL` responses, malformed responses or authentication failures. Policy evaluation is always performed before cache lookup. CNAME inspection is always performed after a cache hit or upstream fetch.

### 9.2 Cache key

```python
CacheKey = (
    canonical_qname,
    qtype,
    qclass,
    dnssec_ok_bit,
    checking_disabled_bit,
)
```

The key must include the query properties that can materially change the response. The first release should bypass caching when it encounters unsupported EDNS options such as client-subnet data. Do not add an EDNS Client Subnet option to upstream requests; the project does not need to disclose client network location to an upstream resolver.

### 9.3 Entry and expiry

| Property | Implementation |
| :--- | :--- |
| **Stored value** | Parsed upstream DNS response plus monotonic insertion time. |
| **TTL selection** | Use the minimum TTL among cacheable answer RRsets as the entry lifetime. |
| **Expiry** | Expire when elapsed monotonic time is greater than or equal to the stored lifetime. |
| **TTL decrement** | On cache hit, deep-copy the stored response and reduce each RRset TTL by elapsed whole seconds; never return a negative TTL. |
| **Maximum entries** | Start with 2,000 entries; use LRU eviction. |
| **Minimum/maximum TTL** | Clamp effective lifetime to a conservative configured range, for example 5–3,600 seconds. |
| **Negative answers** | Do not cache `NXDOMAIN`/`NODATA` in the first release; this avoids implementing RFC 2308 negative TTL semantics. |
| **Invalidation** | A policy version change does not require clearing all positive data because policy is checked first and CNAME policy is rechecked on retrieval. |

### 9.4 Cache metrics
Record `cache_hit`, `cache_miss` and eviction counters. The dashboard should display cache hit ratio as `hits / (hits + misses)` over the selected period, and show average resolver latency separately for cache hits and upstream requests. This makes the performance value of DNS caching demonstrable.

---

## 10. Client identity, authentication and device management

### 10.1 Client enrollment
1. Administrator submits a device label and requested profile through the dashboard.
2. Backend generates a cryptographically random token with at least 256 bits of entropy, using `secrets.token_urlsafe(32)`.
3. Backend computes `SHA-256(token)` and stores only the hash in `clients.token_hash`.
4. The plaintext token is shown once in the enrollment result and placed in the per-client DoH URL. It must not be retrievable later from the database.
5. Participant configures the browser. Last-seen and event counters update on successful requests.

### 10.2 Token validation

```python
import hashlib
import hmac

def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()

def verify_token(presented: str, stored_hash: str) -> bool:
    candidate = token_hash(presented)
    return hmac.compare_digest(candidate, stored_hash)
```

The token is a bearer credential: anyone who obtains it can use that client endpoint until the token is revoked. Treat it like a password. It must be sent only inside the HTTPS URL path, redacted from logs, shown only once and revocable at any time. The browser necessarily stores the endpoint URL in its custom DoH settings; participants must not share screenshots that expose the token.

### 10.3 Authentication layers

| Layer | Purpose | Rule |
| :--- | :--- | :--- |
| **Tailnet admission** | Controls which devices/users can reach the private Serve service. | Use Tailscale ACL/grants to admit only demo clients and admins. |
| **Client token** | Attributes each browser DoH profile and permits revocation. | One token per enrolled browser/device profile; hash at rest. |
| **Admin authorization** | Protects client, policy, alert and replay APIs. | Allow only named Tailscale identities or a separate local admin login in fallback mode. |
| **Rate limiting** | Prevents runaway clients and accidental request floods. | Per token: configurable sustained limit (initial proposal 30 requests/s) with short burst allowance. |
| **Transport encryption** | Protects request names and credentials in transit. | HTTPS through Tailscale Serve; never use plain HTTP for remote clients. |

### 10.4 Identity headers
Tailscale Serve can inject identity headers such as `Tailscale-User-Login` when proxying tailnet requests. These may be used to identify the administrator accessing the dashboard, but they are not a replacement for the DoH client token. The backend must bind only to `127.0.0.1` so an arbitrary LAN client cannot connect directly and spoof the proxy headers. For added assurance, verify expected header names and reject direct admin requests that do not arrive through the trusted proxy path.

### 10.5 Revocation and rotation
Revocation sets `clients.status=revoked` and `revoked_at=now`. Token validation checks status on every request or uses a very short-lived client cache invalidated on revocation. Re-enrollment generates a new token; do not reuse old tokens. Keep the one-time enrollment response out of persistent application logs.

### 10.6 Rate limit behaviour
Use a token-keyed token bucket. Initial configuration: capacity 60 requests, refill at 30 requests per second. A client exceeding the limit receives a valid DNS `SERVFAIL` response over HTTP 200 with `application/dns-message`, and no upstream query is sent. This preserves the DoH response shape while allowing the event log to record `RATE_LIMITED`. These values are adjustable after measurement; the intent is protection against accidental floods, not a security claim about optimal DNS throughput.

---

## 11. Behavioural DNS detection engine

### 11.1 Design principle
The detector is heuristic and explainable. It scores patterns in DNS requests; it does not classify a device as infected and does not automatically quarantine a device. The dashboard must use labels such as “high suspicion”, “unusual DNS pattern” or “tunnelling-like indicators”, not “malware detected”.

### 11.2 Observation window
Maintain a five-minute rolling window per enrolled client. Each accepted query contributes: timestamp, canonical QNAME, leftmost label, QTYPE, response code and decision. Keep only the fields needed for the detector. Use a deque and evict entries older than 300 seconds. The initial implementation can maintain windows in memory; after a process restart, historical event rows remain available but live rolling counters are rebuilt as new requests arrive.

### 11.3 Features

| Feature | Calculation | Interpretation |
| :--- | :--- | :--- |
| **Label entropy** | Shannon entropy of the leftmost label for labels of length $\ge 12$, normalized by $\log_2(36)$. | Random-looking labels can occur in generated subdomains and some legitimate systems. |
| **Long-label score** | $\text{clip}((\text{max\_label\_length} - 20) / 30, 0, 1)$. | Very long labels can be an indicator of encoded payloads or unusual generated names. |
| **Unique-name ratio** | $\text{unique QNAME count} / \text{total query count}$ in the window. Use 0 when the sample is too small. | A high ratio can indicate rapid subdomain generation. |
| **NXDOMAIN ratio** | $\text{NXDOMAIN response count} / \text{total completed query count}$. | A high failure ratio can occur in DGA-like activity, mistyped names or misconfiguration. |
| **Query-rate score** | $\text{clip}(\text{queries\_per\_second} / 5, 0, 1)$. | Unusually high request volume can indicate automation or excessive retries. |

### 11.4 Entropy calculation

```python
import math
from collections import Counter

ALPHABET_SIZE = 36  # a-z and 0-9 after canonicalization

def normalized_label_entropy(label: str) -> float:
    label = label.lower().rstrip(".")
    if len(label) < 12:
        return 0.0
    counts = Counter(label)
    n = len(label)
    entropy = -sum((c / n) * math.log2(c / n) for c in counts.values())
    return min(1.0, entropy / math.log2(ALPHABET_SIZE))
```

### 11.5 Risk score
Normalize each feature to the interval $[0, 1]$, then calculate a weighted suspicion score from 0 to 100:

```python
risk_score = round(100 * (
    0.25 * entropy_score
  + 0.15 * long_label_score
  + 0.20 * unique_name_ratio_score
  + 0.20 * nxdomain_ratio
  + 0.20 * query_rate_score
))

# Initial severity bands:
# 0-49: no alert (retain metrics)
# 50-74: MEDIUM suspicion
# 75-100: HIGH suspicion
```

The first implementation should require at least 10 queries in the five-minute window before emitting an anomaly alert. This avoids high scores based on one or two unusual lookups. Thresholds and weights must be calibrated with the benign and synthetic traffic profiles and reported as engineering choices, not universal threat-detection thresholds.

### 11.6 Alert contents

| Field | Example |
| :--- | :--- |
| **client** | `Demo-Laptop-02` |
| **window** | `12:00:00–12:05:00 UTC` |
| **score / severity** | `82 / HIGH` |
| **indicators** | `0.91 normalized entropy; 0.94 unique-name ratio; 0.65 NXDOMAIN ratio; 2.4 qps` |
| **sample names** | `h8v2...lab.test; p1k9...lab.test; q7z3...lab.test` |
| **explanation** | High uniqueness and random-looking labels observed at elevated rate. Pattern warrants review; not proof of tunnelling. |
| **recommended action** | Inspect the event sample or run a controlled replay. Do not auto-quarantine. |

### 11.7 Baselines and false positives
- Normal browser activity can produce many unique domains due to CDNs, advertisements and analytics.
- Content delivery networks, anti-abuse systems, software updaters and telemetry may use long or generated hostnames.
- A high NXDOMAIN ratio can result from a misconfigured app or simulator scenario.
- The detector must compare features over a time window, display individual indicator contributions and let the administrator dismiss an alert.
- Only controlled synthetic traffic should be used to demonstrate high-risk patterns. No malware or real DNS tunnelling payload is required.

### 11.8 Synthetic profiles

| Profile | Generator behaviour | Expected result |
| :--- | :--- | :--- |
| **normal** | Repeated queries to a small set of benign domains with ordinary A/AAAA mix. | Low suspicion; cache hits increase. |
| **tracker** | Queries to seeded `tracker.lab.test` and `ads.lab.test` rules. | Block events; rule reason visible. |
| **dns-anomaly** | Many long random labels under a reserved `.test` domain; controlled qps and varied nonexistent names. | High uniqueness/entropy and NXDOMAIN indicators; alert generated. |
| **burst** | Short burst of repeated lookups. | Rate feature may increase; rate limiter also protects service. |
| **mixed** | Normal traffic plus a small anomalous burst. | Demonstrates that scores are based on a window and may not immediately cross threshold. |

---

## 12. Policy Time Machine: shadow mode and replay

### 12.1 Purpose
Policy Time Machine lets an administrator evaluate the effect of a proposed block/allow policy without applying it to live DNS responses. It has two operating modes: live shadow evaluation and historical replay.

### 12.2 Live shadow mode
1. Load the active policy version and an explicitly selected candidate version.
2. For each live DNS query, evaluate the question using both versions.
3. Use only the active policy to determine the real DNS response.
4. Record `active_decision` and `shadow_decision` in the query event, along with both version IDs.
5. Aggregate candidate impact by client, domain, category and decision change.

### 12.3 Historical replay
1. Administrator selects a date range and candidate policy version.
2. Read stored `query_events` containing QNAME, QTYPE, `client_id` and the decision context needed for policy evaluation.
3. Evaluate each stored QNAME/QTYPE against the candidate policy snapshot. Do not issue DNS requests to upstream servers during replay.
4. Compare historical active decision with candidate decision and group changes: `ALLOW -> BLOCK`, `BLOCK -> ALLOW`, unchanged.
5. Return a report showing the number of queries and unique clients affected, the top affected domains and candidate policy rules responsible.

### 12.4 Replay output schema

```python
PolicyReplayResult(
    baseline_policy_version=3,
    candidate_policy_version=5,
    total_events=1000,
    unchanged=863,
    newly_blocked=95,
    newly_allowed=42,
    affected_clients=3,
    top_changed_domains=[...],
    generated_at="UTC timestamp"
)
```

### 12.5 Dashboard presentation
Show a side-by-side comparison, a small bar chart for unchanged/newly blocked/newly allowed events, a client impact table and a list of top changed domains. Clearly label the result as a simulation of policy decisions, not proof that the corresponding websites would have loaded successfully or failed. Replay has no network side effects.

### 12.6 Policy versioning rules
- An activated version is immutable. Editing creates a new draft/version.
- Each query event stores the active policy version ID at the time of the decision.
- Candidate policy changes are not activated automatically after a replay.
- Activation requires an explicit administrator action after reviewing the impact report.
- On activation, refresh the in-memory policy snapshot atomically; a query must see either the old complete version or the new complete version, never a partially updated set of rules.

---

## 13. Web dashboard and management API

### 13.1 Interface decision
Use a React + TypeScript + Tailwind web dashboard, not a desktop application. The dashboard is served through the same private HTTPS entry point as the resolver. During development, Vite may run separately on localhost; for the final demo, build the frontend and serve the generated static files from FastAPI so the browser uses one origin.

### 13.2 Dashboard pages

| Page | Required elements |
| :--- | :--- |
| **Overview** | Resolver health, request count, blocked count, cache hit ratio, average latency, active clients, recent alerts. |
| **Live traffic** | Auto-refreshing event table; filters for client, domain, action and response code; query detail drawer. |
| **Devices** | Enroll client, show one-time DoH URL, revoke client, set profile, view last seen and request count. |
| **Policies** | List versions and rules; create/edit draft; activate version; add temporary client exception. |
| **Threat intelligence** | Alert list, score breakdown, indicator explanation, sample QNAMEs and dismiss/acknowledge action. |
| **Policy laboratory** | Select candidate version; run live shadow mode or historical replay; show impact comparisons. |
| **Settings** | Upstream DoH endpoint, cache limits, rate limits, detector thresholds and log retention. |

### 13.3 Update mechanism
Use REST endpoints with JSON and client-side polling every 1–2 seconds for dashboard views. The expected workload is small. WebSockets or server-sent events are unnecessary for the first month and would add operational complexity. Poll with pagination and a cursor/`after_id` parameter so the UI does not repeatedly download the full event table.

### 13.4 API contract

| Method + path | Access | Purpose / request |
| :--- | :--- | :--- |
| `GET /api/v1/health` | Tailnet; basic status | Resolver, upstream, DB and cache health. |
| `GET /api/v1/summary` | Admin | Time-window metrics for overview. |
| `GET /api/v1/events` | Admin | Paginated events; filters: `after_id`, `client_id`, `action`, `since`. |
| `GET /api/v1/clients` | Admin | List enrolled client metadata. |
| `POST /api/v1/clients` | Admin | Enroll client: `{name, profile}`; returns token and DoH URL once. |
| `PATCH /api/v1/clients/{id}` | Admin | Change profile, label or active status. |
| `DELETE /api/v1/clients/{id}` | Admin | Revoke client credential. |
| `GET /api/v1/policies/versions` | Admin | List immutable policy versions. |
| `POST /api/v1/policies/versions` | Admin | Create draft policy version. |
| `POST /api/v1/policies/versions/{id}/activate` | Admin | Activate selected validated version. |
| `POST /api/v1/policies/shadow/start` | Admin | Set candidate policy version for shadow evaluation. |
| `POST /api/v1/simulations/replay` | Admin | Replay a date range against candidate version. |
| `GET /api/v1/alerts` | Admin | List anomaly alerts and indicator breakdowns. |
| `PATCH /api/v1/alerts/{id}` | Admin | Acknowledge or dismiss an alert. |

### 13.5 Example request bodies

```json
// POST /api/v1/clients
{
  "name": "Demo-Laptop-02",
  "profile": "balanced"
}
```

```json
// POST /api/v1/policies/versions
{
  "description": "Block lab trackers; allow one test CDN",
  "rules": [
    {
      "domain": "tracker.lab.test.",
      "match_type": "suffix",
      "action": "block",
      "category": "tracker",
      "priority": 50
    },
    {
      "domain": "cdn.lab.test.",
      "match_type": "exact",
      "action": "allow",
      "category": "exception",
      "priority": 60,
      "client_id": "client-uuid",
      "expires_at": "2026-12-18T15:30:00Z"
    }
  ]
}
```

```json
// POST /api/v1/simulations/replay
{
  "since": "2026-12-18T10:00:00Z",
  "until": "2026-12-18T11:00:00Z",
  "candidate_policy_version": 5
}
```

### 13.6 API response conventions
- Use UUIDs for public entity IDs and UTC ISO-8601 timestamps.
- Return consistent error objects: `{"error": {"code": "...", "message": "..."}}`.
- Paginate events; cap page size at 500 rows.
- Never return `token_hash`. Return plaintext client token only in the one-time enrollment response.
- Keep admin API responses separate from DNS wire responses. Do not route DNS packets through JSON endpoints.

---

## 14. Database schema and event model

### 14.1 Database choice
Use SQLite with SQLAlchemy 2.x. The project is a small single-host demonstration; SQLite avoids a separate database server and is adequate for low-volume event storage. Use foreign keys, indexes and a migration script. Keep live detector windows in memory; persist alert snapshots and query events.

### 14.2 Tables

| Table | Primary fields | Purpose |
| :--- | :--- | :--- |
| `clients` | `id`, `name`, `token_hash`, `profile`, `status`, `tailscale_login`, `created_at`, `last_seen_at`, `revoked_at` | Enrollment and identity. |
| `policy_versions` | `id`, `version_number`, `description`, `created_at`, `created_by`, `is_active` | Immutable snapshots of policy. |
| `policy_rules` | `id`, `version_id`, `domain`, `match_type`, `action`, `category`, `client_id`, `priority`, `expires_at`, `reason`, `enabled` | Rules belonging to one policy version. |
| `query_events` | `id`, `received_at`, `client_id`, `qname`, `qtype`, `qclass`, `rcode`, `decision`, `reason_code`, `matched_rule_id`, `policy_version_id`, `shadow_decision`, `shadow_policy_version_id`, `cache_hit`, `upstream_latency_ms`, `total_latency_ms` | Canonical record of each DNS decision. |
| `anomaly_alerts` | `id`, `client_id`, `window_start`, `window_end`, `score`, `severity`, `indicator_json`, `sample_names_json`, `status`, `created_at` | Explainable detector alerts. |
| `system_settings` | `key`, `value`, `updated_at` | Active policy pointer, upstream endpoint and safe runtime settings. |

### 14.3 Relationships and indexes
- `clients.id` -> `query_events.client_id` (foreign key; retain or anonymize client metadata if deleting a client).
- `policy_versions.id` -> `policy_rules.version_id` and `query_events.policy_version_id`.
- `clients.id` -> `policy_rules.client_id` for client-scoped exceptions; null means global rule.
- Create indexes on `query_events(received_at)`, `query_events(client_id, received_at)`, `query_events(qname)`, `query_events(decision)`, `policy_rules(version_id, domain)`, and `anomaly_alerts(created_at, severity)`.
- Prefer soft revocation over deleting clients so historical event attribution remains available.

### 14.4 Event record example

```json
{
  "id": 1842,
  "received_at": "2026-12-18T10:24:31.125Z",
  "client_id": "client-uuid",
  "qname": "ads.lab.test.",
  "qtype": "A",
  "qclass": "IN",
  "rcode": "NOERROR",
  "decision": "BLOCK",
  "reason_code": "MATCHED_BLOCK_RULE",
  "matched_rule_id": "rule-uuid",
  "policy_version_id": 4,
  "cache_hit": false,
  "upstream_latency_ms": null,
  "total_latency_ms": 2.7
}
```

### 14.5 Retention and privacy
Keep detailed query events only as long as needed for the course demonstration. A configurable default retention period of 7 days is sufficient; provide a manual clear-data action for the demo. Do not store source IP addresses unless they are strictly needed and explicitly approved. Avoid collecting full URLs, page content, HTTP traffic or user credentials. The DoH token is not a user identity and must never be shown in event tables.

---

## 15. Repository structure and implementation sequence

### 15.1 Proposed repository layout

```text
SINKMESH/
├── backend/
│   ├── main.py
│   ├── config.py
│   ├── api/
│   │   ├── doh.py
│   │   ├── admin_clients.py
│   │   ├── admin_policies.py
│   │   ├── events.py
│   │   ├── analytics.py
│   │   └── simulations.py
│   ├── dns_engine/
│   │   ├── parser.py
│   │   ├── resolver.py
│   │   ├── response_builder.py
│   │   ├── upstream.py
│   │   ├── cache.py
│   │   └── cname_inspector.py
│   ├── security/
│   │   ├── authentication.py
│   │   ├── rate_limiter.py
│   │   └── policy_engine.py
│   ├── intelligence/
│   │   ├── windows.py
│   │   ├── features.py
│   │   ├── scorer.py
│   │   └── alerts.py
│   ├── simulation/
│   │   ├── traffic_generator.py
│   │   ├── profiles.py
│   │   └── replay.py
│   ├── database/
│   │   ├── models.py
│   │   ├── session.py
│   │   └── migrations/
│   └── tests/
├── frontend/
│   ├── src/pages/
│   ├── src/components/
│   ├── src/services/api.ts
│   └── package.json
├── scripts/
│   ├── create_admin.py
│   ├── seed_demo_data.py
│   └── smoke_test.py
├── .env.example
├── requirements.txt
└── README.md
```

### 15.2 Backend package baseline

```text
# requirements.txt (initial baseline)
fastapi
uvicorn[standard]
dnspython
httpx
SQLAlchemy>=2.0
aiosqlite
pydantic-settings
pytest
pytest-asyncio
```

Resolve and pin dependency versions once the initial environment is working. Do not use unconstrained dependency versions in the final submission; create a lock file or a fully pinned requirements file before presentation.

### 15.3 Configuration variables

```ini
# .env.example (never commit real secrets)
APP_ENV=development
HOST=127.0.0.1
PORT=8000
DATABASE_URL=sqlite+aiosqlite:///./data/sinkmesh.db
UPSTREAM_DOH_URL=https://cloudflare-dns.com/dns-query
UPSTREAM_TIMEOUT_SECONDS=2.5
MAX_DOH_QUERY_BYTES=4096
SINKHOLE_TTL_SECONDS=60
CACHE_MAX_ENTRIES=2000
CACHE_MIN_TTL_SECONDS=5
CACHE_MAX_TTL_SECONDS=3600
CLIENT_RATE_LIMIT_RPS=30
CLIENT_RATE_LIMIT_BURST=60
ANOMALY_WINDOW_SECONDS=300
ANOMALY_MIN_EVENTS=10
EVENT_RETENTION_DAYS=7
ADMIN_TAILSCALE_USERS=admin@example.invalid
```

Use a configurable upstream endpoint. If Cloudflare DoH is selected for the demo, validate its current endpoint documentation and availability. A different approved upstream can be selected without modifying resolver logic. The `.invalid` administrator identity above is a placeholder and must be replaced locally; do not commit the real value.

### 15.4 Development order inside the codebase

| Order | Module | Build and verify before moving on |
| :--- | :--- | :--- |
| **1** | DNS parser + response builder | Parse test wire messages; build A/AAAA sinkhole responses; verify with `dnspython` tests. |
| **2** | Upstream client + DoH route | Forward one valid query to upstream; return valid DNS wire response over HTTP. |
| **3** | Policy engine | Create exact/suffix test rules; verify domain-boundary matching and precedence. |
| **4** | Cache | Verify hit/miss, TTL decrement, expiry and policy-before-cache behaviour. |
| **5** | Event recorder + schema | Persist accepted query decisions and query events. |
| **6** | Client auth + enrollment | Generate token, store hash, test invalid token and revocation. |
| **7** | Tailscale Serve integration | Open private DoH endpoint from a second enrolled device. |
| **8** | Anomaly engine | Generate rolling features and alerts from real simulator queries. |
| **9** | Shadow/replay engine | Compare active and candidate policies using event records. |
| **10** | React dashboard | Implement overview, events, devices, alerts and policy lab against final API. |
| **11** | Integration and documentation | Run acceptance suite and record final measured results. |

---

## 16. Deployment, configuration and runbook

### 16.1 Host requirements

| Item | Requirement |
| :--- | :--- |
| **Host** | Windows 11 laptop or Linux laptop; a modest 4-core CPU and 8 GB RAM are sufficient for the small demo. 16 GB RAM is comfortable. |
| **Python** | Python 3.12 or newer, virtual environment support. |
| **Browser** | Chrome/Chromium current stable release for primary custom DoH demo. |
| **Network** | Outbound HTTPS to upstream DoH; approved private tailnet connectivity for remote clients. |
| **Storage** | A few hundred MB for source, virtual environment, SQLite and short event retention. |
| **GPU** | Not required. |

### 16.2 Local setup

```powershell
# Create and activate environment (Windows PowerShell)
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1

python -m pip install --upgrade pip
pip install -r requirements.txt

# Create local data folder and initialize schema
mkdir data
python -m backend.database.init_db

# Start backend on loopback only
uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload

# Check local health
curl http://127.0.0.1:8000/api/v1/health
```

### 16.3 Frontend development and release

```bash
# Development only
cd frontend
npm install
npm run dev

# Production build
npm run build
# FastAPI serves frontend/dist at the root path in the demo build.
# Ensure the build output is copied/configured as a static directory.
```

The development frontend may proxy `/api` calls to `http://127.0.0.1:8000`. Before the class demo, build the frontend and mount `frontend/dist` as static assets from FastAPI or a local static server behind the same Serve origin. Avoid mixed-content browser requests or separate public hosting.

### 16.4 Host service startup sequence
1. Verify the environment variables and upstream DoH URL.
2. Initialize or migrate the SQLite database.
3. Load the active policy snapshot and seed the reserved `.test` demonstration rules if this is a fresh demo database.
4. Start FastAPI bound to `127.0.0.1:8000`.
5. Run health check; verify database read/write and upstream DoH health.
6. Start Tailscale and confirm the host is connected to the authorized tailnet.
7. Start Tailscale Serve for local port 8000 and confirm the HTTPS URL is reachable from an enrolled client.
8. Enroll or validate the demo clients, then configure their browser DoH providers.

### 16.5 Primary Chrome/Chromium client configuration
Use a DoH URI template with no URI variables to request POST mode, for example:

```text
https://<host>.<tailnet>.ts.net/doh/<ONE_TIME_CLIENT_TOKEN>/dns-query
```

In Chromium/Chrome, open **Settings -> Privacy and security -> Security -> Use secure DNS**. Select the custom provider option and enter the URI supplied by the SINKMESH enrollment screen. A URI template containing `{?dns}` causes Chromium to use GET; omitting that variable causes POST. The SINKMESH server supports both methods. Use the POST template as the default to keep the token in the path and avoid adding query data to the URL.

### 16.6 Python client smoke test

```bash
# Conceptual test command after creating scripts/doh_client.py
python -m scripts.doh_client \
  --endpoint "https://<host>.<tailnet>.ts.net/doh/<TOKEN>/dns-query" \
  --name example.com \
  --type A

python -m scripts.doh_client \
  --endpoint "https://<host>.<tailnet>.ts.net/doh/<TOKEN>/dns-query" \
  --name ads.lab.test \
  --type A
```

The test client must construct a DNS message with `dnspython`, POST the raw wire bytes using `Content-Type: application/dns-message`, and parse the returned bytes using `dns.message.from_wire`. Do not test by sending JSON to the DoH endpoint.

### 16.7 Fallback hotspot / private LAN runbook
If Eduroam disallows the overlay or does not provide reliable connectivity, place the host laptop and participating clients on a personal hotspot or a controlled private LAN. Use the same Tailscale/Serve path if it is permitted on that network. If the fallback test is performed without Tailscale, use a local HTTPS test certificate only on the private lab network and clearly label that deployment as a fallback test; do not silently downgrade the intended production endpoint to unauthenticated HTTP.

---

## 17. Testing and validation strategy

### 17.1 Unit tests

| Test group | Test cases | Expected result |
| :--- | :--- | :--- |
| **DoH decoder** | Valid GET base64url, missing `dns`, invalid alphabet, excessive query size. | Valid payload decoded; invalid input rejected. |
| **DNS parser** | Valid `A`, `AAAA`, `MX` query; malformed header; unsupported opcode; 0 or 2 questions. | Valid supported query parsed; invalid envelope rejected safely. |
| **Sinkhole builder** | `A` query, `AAAA` query, `TXT` query, original question preserved, `AD` cleared. | Correct answer type/address and flags. |
| **Policy matching** | Exact, suffix, label-boundary, client-specific, expired exception and tie rules. | Deterministic decision and reason. |
| **Cache** | First miss, second hit, TTL countdown, expiry, LRU eviction and blocked rule before cache. | Correct cache behaviour; newly blocked name never leaks cached answer. |
| **CNAME inspector** | Unblocked alias, blocked target, loop, >10 aliases. | Only valid bounded chain is accepted; blocked alias triggers sinkhole. |
| **Anomaly scoring** | Benign repeated set, high-entropy unique names, NXDOMAIN burst, low-sample window. | Expected feature movement and thresholds; no alert for insufficient sample. |
| **Replay** | Active vs candidate rules on saved event fixture. | Expected count of changed decisions; no upstream call. |
| **Authentication** | Valid, invalid, revoked token and one-time enrollment. | Only valid active token admitted; secret hash only stored. |

### 17.2 Integration tests
- POST a real DNS wire query through the local FastAPI endpoint and parse the returned wire response.
- POST the same query through Tailscale Serve from a second tailnet device.
- Configure Chrome custom DoH and verify that a browser navigation produces a corresponding SINKMESH event.
- Check a blocked `A` and `AAAA` query from the browser and from the Python test client.
- Change a rule while a response is cached; verify policy evaluation blocks the next query before cache lookup.
- Revoke one client token; verify the revoked client cannot query while another client remains functional.
- Run simulator profile `normal`, `tracker`, `anomaly` and `mixed`; verify query logs, alerts and replay results.

### 17.3 Network diagnostics

| Diagnostic | What it proves |
| :--- | :--- |
| Open the Serve URL in a client browser | Tailnet reachability, hostname resolution and TLS certificate. |
| `tailscale status` on host and client | Both endpoints are authenticated and connected to the same authorized tailnet. |
| Tailscale connection diagnostics / status view | Whether peer path is direct or relayed, where visible. |
| `curl http://127.0.0.1:8000/api/v1/health` on host | Backend process is listening locally. |
| `curl https://<serve-host>/api/v1/health` on client | Private HTTPS proxy reaches backend. |
| SINKMESH event row after test lookup | Request completed the full DoH and policy path. |

### 17.4 Performance measurement
Collect at least 100 queries per test class and report median, p95 and maximum total latency separately for cache hits, upstream forwards and blocked synthetic responses. Measure cache hit ratio as well. Run tests from the same client and network conditions for fair comparison. Record the host CPU/RAM and approximate client count in the report. Avoid publishing fixed throughput claims before measurement.

### 17.5 Regression suite
Run `pytest` before every integration demo. Keep DNS test fixtures as binary wire messages or generate them deterministically with `dnspython`. Use reserved `.test` names in tests so the suite does not depend on external DNS or internet access.

---

## 18. Security, privacy and operational safeguards

### 18.1 Network exposure
- Bind FastAPI to `127.0.0.1`, not `0.0.0.0`, for the Serve deployment.
- Use Tailscale Serve, not Funnel, for private tailnet-only access.
- Apply tailnet ACLs/grants that admit only the server, enrolled demo clients and administrator.
- Never expose UDP/53, TCP/53 or the DoH service as an unrestricted public resolver.
- Keep the upstream resolver URL in configuration and reject user-controlled arbitrary upstream URLs.

### 18.2 Request and resource limits
- Max inbound DNS request size: 4 KiB for the course implementation.
- Max upstream response size: configure a bounded limit (e.g. 16 KiB) and return `SERVFAIL` if exceeded.
- Upstream timeout: 2.5 seconds initially; use a bounded retry policy or no retry in the first release.
- One DNS question per message; `QUERY` opcode only.
- Per-client token bucket rate limiting; cap event page sizes and replay date ranges.
- Limit CNAME traversal to 10 hops and anomaly window storage to the five-minute window.

### 18.3 Privacy controls
- Do not collect traffic from non-participating devices. The client must explicitly configure the custom DoH endpoint.
- Store DNS metadata required for the course project only. DNS names themselves may reveal sensitive browsing interests; restrict dashboard access.
- Redact client tokens from application logs, reverse-proxy logs and screenshots.
- Use a short retention period and provide a clear-data function.
- Do not use collected events to profile participants or infer personal characteristics.

### 18.4 Admin safeguards
- Protect all management endpoints with administrator authorization.
- Use CSRF protection or same-site secure session controls if cookie-based admin authentication is implemented.
- Validate and sanitize policy inputs; reject malformed domain names, unsupported action values and unbounded expiry values.
- Require explicit confirmation before activating a policy or quarantining a client.
- Log administrator actions such as policy activation, token revocation and temporary exception creation.

### 18.5 Responsible demo operations
The demonstration should use the team’s own enrolled devices, reserved test domains and synthetic traffic. Do not alter Eduroam DNS, run rogue DHCP, spoof DNS responses on the campus LAN, scan other students’ devices, or capture DNS traffic from the wider network. Obtain instructor/ICT approval for the overlay-network demonstration before using it on campus.

---

## 19. Failure handling and known limitations

| Failure / limitation | Expected behaviour and mitigation |
| :--- | :--- |
| **Tailscale blocked by Eduroam** | Use an approved hotspot/private LAN. The application and DoH endpoint stay the same. |
| **DERP/direct path unavailable** | Private service cannot be reached. Do not evade network controls; switch to the fallback network. |
| **Upstream DoH outage** | Return `SERVFAIL`, record upstream health failure and show a degraded status. Do not return stale data by default. |
| **SQLite unavailable or disk full** | Expose storage degradation in health; avoid crashing the DNS process where possible; report missing event persistence. |
| **Host laptop sleeps/disconnects** | Clients cannot resolve via SINKMESH. Keep host powered and test a fallback client configuration before demo. |
| **Browser ignores custom DoH** | Use the Python DoH client to demonstrate the protocol and explain browser policy limitations; do not alter managed settings. |
| **Client token leaks** | Revoke and re-enroll the affected client. Never reuse the leaked token. |
| **Anomaly false positive** | Show the feature breakdown, acknowledge/dismiss alert and tune threshold using benign baseline data. |
| **DNSSEC-protected domain behaviour** | SINKMESH does not validate DNSSEC. It clears `AD` for synthesized responses and documents this limitation. |
| **Browser scope** | Only browser traffic using configured DoH is filtered; OS applications and other browsers are not automatically covered. |
| **Single host** | No failover/cluster. A single host outage interrupts all enrolled clients. |
| **Upstream privacy** | The configured upstream resolver still receives allowed DNS queries. SINKMESH is not an anonymity service. |

---

## 20. Demonstration plan and evaluation metrics

### 20.1 Demonstration setup

| Device | Role | Configuration |
| :--- | :--- | :--- |
| **Host laptop** | SINKMESH server and dashboard | Python backend, SQLite, React build, Tailscale Serve. |
| **Client laptop A** | Allowed browsing client | Tailscale connected; Chrome custom DoH with Client-A token. |
| **Client laptop B** | Filtering/anomaly client | Tailscale connected; Chrome custom DoH with Client-B token. |
| **Optional phone** | Dashboard viewer | Tailnet browser access to dashboard; not required for DNS testing. |

### 20.2 Scripted demonstration sequence
1. Open the dashboard and show the resolver, upstream and database health state.
2. Show the host and client devices connected to the approved private tailnet. Mention that the classroom router and DHCP settings are unchanged.
3. From Client A, visit a benign permitted domain and show the real DNS response and `ALLOW` event.
4. From Client B, query `ads.lab.test` and show the `A` response `0.0.0.0`, `BLOCK` decision, matched rule and client attribution.
5. Query the same allowed domain again and show the cache-hit metric and lower response time.
6. Run the DNS anomaly simulator through the DoH endpoint. Show the rolling feature values and an alert marked high suspicion, not a malware verdict.
7. Create a candidate block rule and run a policy replay. Show newly blocked/newly allowed counts without changing live behaviour.
8. Activate the policy only after reviewing the impact, then demonstrate that the decision changes for a subsequent query.
9. Revoke Client B and show that its token no longer authenticates. Restore the browser DNS configuration at the end.

### 20.3 Metrics to present

| Metric | How to calculate / demonstrate |
| :--- | :--- |
| **Total DNS queries** | Count of persisted `query_events` over demo interval. |
| **Blocked ratio** | `BLOCK` events / completed DNS events. |
| **Cache hit ratio** | Cache hits / (cache hits + cache misses). |
| **Latency** | Median and p95 total latency separated by blocked, cached and upstream responses. |
| **Client attribution accuracy** | Number of test events attributed to correct client / number of test events. |
| **Anomaly detection response** | Synthetic runs that cross the configured threshold and display expected indicators. |
| **Policy impact** | Number of historical decisions changed by candidate policy replay. |
| **Revocation effectiveness** | Whether a revoked token is rejected on the next request. |

### 20.4 Evidence to capture
- Architecture diagram and approved network topology.
- Chrome/Chromium custom DoH setting with token obscured.
- Allowed DNS lookup and returned upstream answer.
- Blocked `A` and `AAAA` DNS responses in the test client or resolver log.
- Dashboard event rows showing correct client and rule reason.
- Anomaly alert with its indicator breakdown and sample `.test` domains.
- Policy replay comparison result.
- Pytest summary and measured latency/cache statistics.

---

## 21. Four-week delivery schedule

| Period | Implementation tasks | Exit milestone |
| :--- | :--- | :--- |
| **Week 1: DNS core** | Create repo/environment; implement DoH GET/POST; parser validation; upstream forwarding; sinkhole response builder; unit tests. | A local Python DoH client can resolve a permitted domain and receive null IP for blocked A/AAAA. |
| **Week 2: policy + networking** | Implement policy model, cache, event persistence, client enrollment/revocation; deploy Tailscale Serve; test from a second device. | Two clients can send real DoH requests and events are attributed correctly. |
| **Week 3: intelligence + control** | Implement five-minute anomaly windows, scoring, seeded simulator, candidate policy versioning and replay; build dashboard core pages. | Anomaly alert and policy replay work using real resolver-generated events. |
| **Week 4: integration + polish** | Add CNAME inspection if time; complete UI, performance tests, security checks, documentation, fallback network and scripted demo. | Stable presentation build with evidence, test results and documented limitations. |

### 21.1 Team parallelization (if working in a group)

| Workstream | Primary ownership | Dependency |
| :--- | :--- | :--- |
| **DNS engine** | DoH route, parser, upstream, response builder, cache. | Defines event contract and resolver service interface. |
| **Policy/security** | Rules, client auth, rate limiter, policy versioning. | Shares canonical client and policy models. |
| **Intelligence** | Feature extraction, score, simulator and replay. | Consumes event schema and policy evaluator. |
| **Frontend/integration** | Dashboard pages, API integration, test/demo runbook. | Consumes stable API schemas; does not duplicate business logic. |

If there are only two team members, combine **DNS engine + policy/security** as one workstream and **intelligence + frontend** as the other, then integrate at the end of Week 2. Do not let the frontend team invent separate policy logic in TypeScript; policy decisions must come from the backend.

---

## 22. References and protocol resources

The following sources define the protocol and implementation behaviour referenced by this specification. Product documentation can change; check the current installed version and vendor documentation before deployment.

- **[R1]** IETF RFC 8484 — DNS Queries over HTTPS (DoH). https://datatracker.ietf.org/doc/html/rfc8484  
  Defines HTTP GET/POST mapping, base64url `dns` parameter, `application/dns-message` media type and DoH server behaviour.
- **[R2]** Tailscale Docs — Tailscale Serve. https://tailscale.com/docs/features/tailscale-serve  
  Private tailnet service exposure, HTTPS certificate requirements, ACL behaviour and local service proxying.
- **[R3]** Tailscale Docs — Serve CLI reference. https://tailscale.com/docs/reference/tailscale-cli/serve  
  Current CLI syntax and serving local ports/services.
- **[R4]** Tailscale Docs — DERP servers. https://tailscale.com/docs/reference/derp-servers  
  Explains DERP relay purpose and end-to-end encrypted WireGuard packet relay.
- **[R5]** Tailscale Docs — Connection types. https://tailscale.com/docs/reference/connection-types  
  Direct, DERP-relayed and peer-relayed connection behaviour.
- **[R6]** Chromium — DNS over HTTPS. https://www.chromium.org/developers/dns-over-https/  
  Custom DoH URI templates; `dns` variable selects GET, absence selects POST.
- **[R7]** dnspython Documentation. https://www.dnspython.org/  
  Python DNS message parsing and construction toolkit.
- **[R8]** dnspython — Making DNS Messages. https://dnspython.readthedocs.io/en/latest/message-make.html  
  Reference for response-message construction and message manipulation.
- **[R9]** FastAPI — Request and response handling. https://fastapi.tiangolo.com/reference/request/  
  Accessing raw HTTP request data for binary DNS payloads.
- **[R10]** FastAPI — Custom responses. https://fastapi.tiangolo.com/advanced/custom-response/  
  Returning raw response bodies with explicit media types.
- **[R11]** Blocky — DNS proxy. https://github.com/0xERR0R/blocky  
  Open-source reference for client groups, DNS filtering, cache and CNAME handling.
- **[R12]** Pi-hole FTL configuration. https://github.com/pi-hole/docs/blob/master/docs/ftldns/configfile.md  
  Reference for DNS blocking response modes, including NULL address behaviour.
- **[R13]** Zeek DNS logs. https://docs.zeek.org/en/current/reference/logs/dns.html  
  Reference for DNS event fields and structured DNS telemetry.

---

## Appendix A. Implementation decisions checklist

| Decision | Selected baseline |
| :--- | :--- |
| **DoH endpoint** | POST and GET at `/doh/{token}/dns-query`. |
| **Primary transport** | Tailscale Serve over private tailnet HTTPS. |
| **Campus fallback** | Approved personal hotspot or controlled private LAN. |
| **Backend** | Python 3.12+, FastAPI, dnspython, httpx. |
| **Persistence** | SQLite + SQLAlchemy 2.x / aiosqlite. |
| **Frontend** | React + TypeScript + Tailwind; static build served from backend. |
| **Upstream** | Configurable upstream DoH URL; not user-supplied per request. |
| **Blocked A / AAAA** | `0.0.0.0` / `::` with 60-second TTL. |
| **Other blocked types** | `NODATA` by default; `NXDOMAIN` optional strict mode. |
| **Policy order** | Client/global scope + most-specific match + priority + deny tie-break. |
| **Anomaly detector** | 5-minute sliding window; 5 normalized indicators; 0–100 heuristic score. |
| **Alert thresholds** | 50–74 medium; 75–100 high; minimum 10 events. |
| **Cache** | Positive answers only; 2,000-entry LRU; bounded TTL; policy before cache. |
| **Client identity** | One 256-bit random token per enrolled browser profile; hash stored. |
| **Admin auth** | Tailnet identity allowlist or local admin login in private fallback mode. |
| **Retention** | 7 days default for detailed query events. |

---

## Appendix B. Final pre-demo checklist

- [ ] Host backend listens on `127.0.0.1:8000` only.
- [ ] Active policy version is loaded and seeded with reserved `.test` rules.
- [ ] Upstream DoH health check succeeds.
- [ ] Private Serve URL is reachable from each authorized demo client.
- [ ] Tailnet access controls include only the intended devices/users.
- [ ] Each client has an individual token; plaintext token is not stored or logged.
- [ ] Chrome custom DoH uses the exact endpoint URI and a valid HTTPS certificate.
- [ ] Allowed, blocked, cached, anomaly and replay demo commands have been rehearsed.
- [ ] Fallback hotspot/private LAN is available and tested.
- [ ] No router, DHCP, campus DNS or non-participant device configuration has been changed.
- [ ] After the demo, restore browser DNS settings and revoke temporary credentials if required.