# Patch availability — Java4Shell (CVE-2026-114938)

Status as of 2026-11-18. Vendors continue to publish; this file is updated as fixed builds are
verified. **The complete fix is a fixed JDK build.** There is no JVM configuration flag that removes
the vulnerable decoder path, and disabling Base64 decoding is not generally possible.

## Fixed builds verified by us

| Vendor | Fixed build | Released | Evidence |
|---|---|---|---|
| Amazon Corretto 8 | **8.514.01.1** | 2026-11-17 | Corretto changelog; older format without CVE table |
| Amazon Corretto 11 | **11.0.33.1.1** | 2026-11-17 | Corretto changelog; older format without CVE table |
| Amazon Corretto 17 | **17.0.21.1.2** | 2026-11-17 | Corretto changelog lists CVE-2026-114938 |
| Amazon Corretto 21 | **21.0.13.1.2** | 2026-11-17 | Corretto changelog lists CVE-2026-114938 |
| Amazon Corretto 25 | **25.0.5.1.2** | 2026-11-17 | Corretto changelog lists CVE-2026-114938 |
| Amazon Corretto 27 | **27.0.1.1.4** | 2026-11-17 | Corretto changelog lists CVE-2026-114938; imports jdk-27.0.1.1+4 |

The Corretto 8 and 11 changelogs do not carry a CVE table; their fixed status rests on the release
date and the imported OpenJDK baseline, not on an explicit CVE line.

## Upstream and Oracle

**Fixed builds named by the Canadian Centre for Cyber Security (AL26-029, page read 18 Nov 2026):**

| Product | Affected | Fixed |
|---|---|---|
| Oracle Java SE 8 | 8u511b33-perf | **8u513-perf** |
| Oracle Java SE 17 | 17.0.6 to 17.0.21.0.3 | **17.0.21.1** |
| Oracle Java SE 21 | 21.0.13.0.3 and prior | **21.0.13.1** |
| Oracle Java SE 25 | 25.0.5.0.3 and prior | **25.0.5.1** |
| Oracle Java SE 27 | 27.0.1.0.3 and prior | **27.0.1.1** |
| Oracle GraalVM for JDK | 17.0.6–17.0.21.0.3 and 21.0.0–21.0.13.0.3 | **17.0.21.1, 21.0.13.1** |
| Oracle GraalVM EE | 21.3.20.0.3 and prior | **21.3.20.1** |
| Oracle OpenJDK | 17.0.6–27.0.1.0.3 | **27.0.1.1** |

The Oracle CPU page we captured does not display the `8u513` build string, so that specific line rests
on the Canadian Centre's reading of Oracle's advisory; the 17/21/25/27 lines match the OpenJDK patch
releases that Corretto imports. **Numbering differs by vendor:** Oracle Java 8 fixed is `8u513-perf`,
Amazon Corretto 8 is `8.514.01.1`, OpenJDK 8u is `8u514-b01`. Do not compare strings across vendors.

- **OpenJDK advisory** (2026-11-17): affected 27.0.1.0.3, 25.0.5.0.3, 21.0.13.0.3, 17.0.21.0.3,
  11.0.33, 8u512 and earlier; fixed patch releases as above.
- **Oracle CPU November 2026**: https://www.oracle.com/security-alerts/cspunov2026.html
- The same patch set contains nine further Java SE CVEs (CVE-2026-114939 to CVE-2026-114947) and
  OpenJFX CVE-2026-86144. Treat the update as a security patch set, not a single-CVE fix.

## Pending verification

| Vendor | Expected | Status |
|---|---|---|
| Eclipse Temurin / Adoptium | 17.0.21+, 21.0.13+, 25.0.5+ security builds | awaiting advisory/release notes |
| Azul Zulu | platform builds | awaiting |
| Microsoft Build of OpenJDK | builds | awaiting |
| BellSoft Liberica | builds | awaiting |
| SAP SapMachine | builds | awaiting |
| Red Hat OpenJDK | errata | Red Hat CVE page not yet published |
| Alibaba Dragonwell, Tencent Kona, others | builds | not yet checked |

Do not assume a vendor is unpatched because this table says "awaiting": check the vendor's own
release notes. Update this table when you verify a build.

## Compensating controls when patching is delayed

CISA recommends restricting and validating Base64 input at the application boundary, enforcing
input-size limits, and limiting unauthenticated access. These reduce exposure of specific endpoints;
they are **not** a fix. A JVM startup flag, `-XX:-UseBASE64Intrinsics`, also suppresses the vulnerable
intrinsic (mechanism verified in OpenJDK source; see `03-guidance/MITIGATION.md`), at a Base64
performance cost and with the same "not a fix" caveat. Useful prioritisation:

1. **Identity and access services first** — Keycloak, PingFederate, and anything that decodes Base64
   in authentication headers before credentials are checked.
2. **Internet-facing CI and artefact services** — Jenkins, Atlassian, JFrog.
3. **Data services with authenticated access** — Kafka, Solr, Elasticsearch, Gerrit, Spinnaker.
4. **Everything else that embeds a JVM** — appliances, build agents, container images.

## Product-vendor advisories (products that embed a JVM)

| Vendor | Advisory | State (as of 18 Nov 2026) |
|---|---|---|
| Cisco | `cisco-sa-nov2026-java-rce-eCa6ss9z`, "Vulnerability in Oracle OpenJDK (Java4Shell) Affecting Cisco Products" | **Version 1.7, Final, 16 Dec 16:44 GMT; Workarounds: Yes** (disable the vulnerable Java features; product-specific in each tracking defect; no universal workaround). Shipped fixes: Splunk AppDynamics (SVD-2026-1102) Agents available / Enterprise Console 26.7.4 / VA 26.7.2+; Cisco IQ VA 1.3.2 (Dec 2026). ETAs: Smart PHY 27.1 (Mar 2027); Secure Workload 4.1 (Feb 2027); Secure Network Analytics 7.6.1/7.6.0/7.5.3 (TBD); Crosswork Workflow Manager 3.0 (Dec 2026); License On-Prem 10-202701 (Feb 2027); Private 5G 11.86.0 (TBD); UCC SMI 2027.01.1 (Jan 2027); UCC NRF TBD; Optical Network Planner 27.2.1 (TBD); Optical Networking Controller CSCwx86823 26.4.1 (TBD); HyperFlex HX patch planned Jan 2027; Finesse/UCCE Cloud Connect/UIC 15.0(1)SU3 (Jan 2027); Intersight VA 1.1.9 (TBD). Catalyst Center, NextFusion, IOS XE, UCS Central not affected |
| Apache Shiro | Shiro blog, 18 Nov | **Not a Shiro vulnerability.** `CookieRememberMeManager` Base64-decodes the remember-me cookie via `java.util.Base64`, so that path can reach the vulnerable decoder; exposure still depends on JDK, CPU and reachability. Fix is a patched JDK; changing Shiro version alone does not help. Temporary JVM flag repeated |
| Siemens | **two advisories**: `SSA-272816` (Industrial Edge) and `SSA-810379` (Siveillance Control) | `SSA-272816` V1.0, 18 Nov: **affected, no fix available** for Industrial Edge Management Pro V1, Pro V2 and Virtual (all versions); not affected Device Kit (no Java) and IEM Cloud; mitigation block direct internet access or shut down. **`SSA-810379` V1.0, 19 Nov, CVSS 8.1: Siveillance Control and Siveillance Control Pro, all versions, affected, no fix available**; mitigation `-XX:-UseBASE64Intrinsics` until fixed. **SSA-272816 moved to V1.2 on 1 Dec with fixes: IEM Pro V1 update to V1.15.21, Pro V2 to V2.3.3, Virtual to V3.0.3** (IE Hub). V1.1 had added the network mitigation detail  **SSA-489635 V1.0 (8 Dec, CVSS 8.1): Private Mendix Platform V1.24/V2.8.0/V2.8.1 before V2.8.2; remediate by pulling updated registry base images.** |
| Keycloak | Keycloak guidance post, updated **19 Nov 08:00 UTC** | **Fixed images available: 26.8 images updated to Red Hat OpenJDK 21.0.13.1**, tags include `latest`, `26.8`, `26.8.2` and **`26.8.2-3`**; fixed versions named as 17.0.21.1, 21.0.13.1, 25.0.5.1. Prefer upgrading to a fixed image. Interim flag `-XX:-UseBASE64Intrinsics` via `JAVA_OPTS_APPEND` (Operator: `JDK_JAVA_OPTIONS`) only for hosts that cannot upgrade yet; verify with `jcmd ... VM.flags -all` |
| Red Hat OpenJDK | Red Hat CVE API, re-read 19 Nov | **Critical**. Fixed builds released 18 Nov: Red Hat Build of OpenJDK **17.0.21.1, 21.0.13.1, 25.0.5.1** (portable and Windows). **RHEL channel errata published 19 Nov**: 29 fixed entries including RHEL 8/9/10 `java-17-openjdk` **17.0.21.1.2**, `java-21-openjdk` **21.0.13.1.2** and `java-25-openjdk` **25.0.5.1.2**, plus EUS/E4S/TUS/SAP channels. Patch via the channel errata. Also affected: RHBK, OpenShift Pipelines, Quarkus mandrel builders, EAP 7/8 and JWS 7 images, Hardened Images, Konflux UBI openjdk-21. Java 8/11 not affected |
| Ubuntu | ubuntu.com/security/CVE-2026-114938, read 19 Nov | Fixes published 18 Nov: **openjdk-17 `17.0.21.1+2-1~<release>.1`** (20.04–26.10), **openjdk-21 `21.0.13.1+2-1~<release>.1`** (20.04 via Ubuntu Pro ESM Apps), **openjdk-25 `25.0.5.1+2-1~<release>.1`** (22.04–26.10), **openjdk-27 `27.0.1.1+4-1~26.10.1`** (26.10). **Still vulnerable: `openjdk-21-crac`, `openjdk-25-crac`**; `openjdk-26` needs evaluation |
| Debian | Debian security tracker, read 19 Nov | Debian 13 trixie: **openjdk-21 `21.0.13.1+2-1~deb13u1`**, **openjdk-25 `25.0.5.1+2-1~deb13u1`** fixed. Debian 12 bookworm: **openjdk-17 `17.0.21.1+2-1~deb12u1` fixed via DLA-4917-1** in the security suite; the base pocket still shows the older version until a point release |
| Tenable (own products) | Tenable update, 19 Nov | **Tenable Enclave Security and Tenable OT listed as affected** by Tenable's product statement (vendor-reported; we have not verified versions or fixed builds). Tenable customers should follow its statement  **Updated 2 Dec:** statement now lists all affected Tenable products including available patches (vendor-reported; details on Tenable's page). |
| Eclipse Temurin | Adoptium release metadata, read 19 Nov | Fixed builds on 18 Nov: **jdk-17.0.21.1+2, jdk-21.0.13.1+2, jdk-25.0.5.1+2**. Keycloak guidance says **Linux** has released while other platforms are in progress, so check your platform |

If you run a product that embeds a JVM (Atlassian, Jenkins, JFrog, Ping, Cisco and others), check the
vendor's own advisory rather than assuming either state. This table is updated only when a vendor
advisory is read and verified by this programme.

## Verify the gate, not just the version

An affected JDK on a CPU without AVX-512 VBMI does not execute the vulnerable path, and a
VBMI-capable CPU with a patched JDK is not affected. Use
`02-detections/common/check-java4shell-exposure.sh` to report both facts per host.
