2026-11-23 FINDING: replay across client session changes; encoded as client regression tests.
2026-11-23 FINDING: escaped provider transaction handles; encoded as scope-lifetime regression test.
2026-11-23 FINDING: encoded auth paths could be shadowed by static routing; encoded as route reservation regression test.
2026-11-23 DONE: offline Node 22 test suite 36/36; actual Bun, native defuss dependencies and browser gates UNKNOWN (no network/deps).
2026-11-23 DONE: v0.2 fixes the admin authorization TOCTOU and response cancellation cross-session replay; deterministic tests assert both invariants.
2026-11-23 DONE: offline Node 22 test suite 57/57 and schema inference type checks; native upstream, browser and package gates remain UNKNOWN.

2026-11-23T23:36:59Z s=2a2a1289 DONE fp=9860b9be51f0 cov=91.5% paths=.github/workflows/verify.yml,AGENTS.md,ARCH.md,CHANGELOG.md(+59)
2026-11-23T23:36:59Z s=2a2a1289 FINDING src/keys.ts:StorageKeyStore.name learn=test: tests/v02.test.mjs 'encrypted key files use portable lowercase storage names across rewrap and reconcile' failed before, passes after; VERIFY rule storage.porta
2026-11-23T23:36:59Z s=2a2a1289 FINDING src/serve.ts:createAuthHandler admin services/invitations learn=test: tests/v02.test.mjs 'admin service creation is authorized for the tenant it is created in' failed before (1 service in default), passes after; VERIFY rule securi
2026-11-23T23:36:59Z s=2a2a1289 FINDING src/serve.ts:body learn=test: tests/v02.test.mjs 'HTTP mutations without payload accept the empty body stream Node adapters attach' failed before, passes after; VERIFY rule http.empty-body
2026-11-23T23:36:59Z s=2a2a1289 FINDING src/index.ts:public type exports learn=test: scripts/package-e2e.mjs compiles a consumer with declaration emit; mutation check with old exports failed with 2x TS2742 + 1x TS4023; VERIFY rule package.declar
2026-11-23T23:36:59Z s=2a2a1289 FINDING package.json:scripts.coverage; Makefile:coverage learn=verifier: Makefile coverage fails when the report lists no source module (guard rejects the old empty report); VERIFY rule gate.coverage-nonempty
2026-11-23T23:36:59Z s=2a2a1289 FINDING src/browser.ts:20; src/util.ts:210 learn=verifier: make lint (oxlint --deny-warnings) is part of make verify and the VAE gate
2026-11-23T23:36:59Z s=2a2a1289 FINDING package.json:scripts.e2e; scripts/http-e2e.mjs learn=verifier: package.json test:http in e2e; VERIFY rule e2e.every-route; route table mismatch or non-2xx fails the run
2026-11-23T23:36:59Z s=2a2a1289 FINDING scripts/native-e2e.mjs:dir learn=none: Harness-only; make integration exercises it on every run
2026-11-23T23:36:59Z s=2a2a1289 FINDING scripts/browser-e2e.mjs:engine.launch learn=none: Harness-only; make e2e runs all three engines on every run
2026-11-23T23:36:59Z s=2a2a1289 FINDING src/util.ts:string learn=test: tests/auth.test.mjs 'names, claims and emails reject control characters' fails under the mutation, passes on the real code
2026-11-26T11:03:07Z s=2a2a1289 DONE fp=9fccedc6dadb cov=90.5% paths=.github/workflows/verify.yml,AGENTS.md,ARCH.md,CHANGELOG.md(+63)
2026-11-26T11:03:07Z s=2a2a1289 FINDING src/host.ts:fetch learn=test: tests/host.test.mjs asserts 403 for /unknown/auth/me without the credential
2026-11-26T11:03:07Z s=2a2a1289 FINDING src/host.ts:authenticate learn=test: tests/host.test.mjs rejects 'member', [1] and {length:1} with INVALID_INPUT; fails before the fix with TypeError
2026-11-26T11:03:07Z s=2a2a1289 FINDING src/host.ts:HostedAppOptions learn=test: scripts/package-e2e.mjs compiles a peerless consumer re-exporting createAuthHost, authenticate, tenantAdmin and plugin results
2026-11-26T11:03:07Z s=2a2a1289 FINDING src/host.ts:tenantAdmin learn=verifier: tests/host.test.mjs DELETE /admin/tenants/acme answers 403; rule security.tenant-admin
2026-11-26T11:03:07Z s=2a2a1289 FINDING scripts/host-e2e.mjs:other app learn=memory: MEMORY line [hosting]
2026-11-26T11:03:07Z s=2a2a1289 FINDING scripts/host-e2e.mjs:rate check learn=verifier: rule security.host-forwarded-trust and e2e.hosted
2026-11-26T11:03:07Z s=2a2a1289 FINDING VALIDATION.md:53 learn=none: number sync, checked by reading the coverage report
2026-11-26T11:03:07Z s=2a2a1289 FINDING scripts/host-e2e.mjs:rate check comment learn=none: comment wording
2026-11-26T11:14:49Z s=2a2a1289 DONE fp=29438e23604f cov=90.0% paths=.github/workflows/verify.yml,AGENTS.md,ARCH.md,CHANGELOG.md(+63)
2026-11-26T11:14:49Z s=2a2a1289 FINDING scripts/host-e2e.mjs:proxy learn=verifier: e2e.hosted rule; host e2e prints the proxy it used
2026-11-26T11:14:49Z s=2a2a1289 FINDING VALIDATION.md:coverage row learn=memory: MEMORY line coverage variance
2026-11-26T11:22:30Z s=2a2a1289 DONE fp=29438e23604f cov=90.5% paths=.github/workflows/verify.yml,AGENTS.md,ARCH.md,CHANGELOG.md(+63)
2026-11-26T12:08:04Z s=2a2a1289 DONE fp=ffb4b4a462e6 cov=91.5% paths=CHANGELOG.md,README.md,VALIDATION.md,bun.lock(+5)
2026-11-26T12:08:04Z s=2a2a1289 FINDING package.json:peerDependencies.defuss-db learn=none: version evidence lives in VALIDATION.md and docs/UPSTREAM.md
2026-11-26T12:08:04Z s=2a2a1289 FINDING src/server.ts:privateDirectory learn=test: tests/server.test.mjs covers the directory-link, ancestor-link and owner-only refusals; rule storage.canonical-directory
2026-11-26T12:08:04Z s=2a2a1289 FINDING Makefile:coverage learn=test: tests/server.test.mjs
2026-11-26T12:12:41Z s=2a2a1289 DONE fp=197d13877d54 cov=91.1% paths=CHANGELOG.md,Makefile
2026-11-26T12:12:41Z s=2a2a1289 FINDING Makefile:coverage learn=verifier: rule gate.coverage-nonempty keeps the guard; the Makefile comment records the cause
2026-11-26T18:04:19Z s=dcdb118f FAIL security.replay-test
2026-11-26T18:08:18Z s=dcdb118f DONE fp=ffc0db952216 cov=91.1% paths=ARCH.md,CHANGELOG.md,Makefile,README.md(+18)
2026-11-26T18:08:18Z s=dcdb118f FINDING src/serve.ts:createAuthHandler, src/host.ts learn=test: VERIFIED: tests/auth.test.mjs 'HTTP refresh tokens travel in the JSON body...' and tests/host.test.mjs 'host serves sign-in under the prefix...' assert no Set-C
2026-11-26T18:08:18Z s=dcdb118f FINDING src/client.ts:createAuthClient refreshTokens, forget learn=test: VERIFIED: tests/auth.test.mjs: two clients sharing a store share one session, resume, concurrent refresh where locks exist, logout clears it; a stale 401 keeps 
2026-11-26T18:08:18Z s=dcdb118f FINDING src/sessions.ts:refresh, src/auth.ts:AuthPolicy.refreshReuseMs, src/records.ts:RefreshRow.usedAt learn=test: VERIFIED: tests/auth.test.mjs 'a spent refresh token gets new tokens within the reuse grace...' with a controlled clock; scripts/host-e2e.mjs both tabs refresh 
2026-11-26T18:08:18Z s=dcdb118f FINDING tests/auth.test.mjs replay tests, scripts/native-e2e.mjs, scripts/native-concurrency.mjs, scripts/native-worker.mjs learn=none: VERIFIED: make verify: Native node and bun passed, 72 tests per runtime.
2026-11-26T18:08:18Z s=dcdb118f FINDING scripts/host-e2e.mjs learn=test: VERIFIED: host node and host bun passed in make verify.
2026-11-26T18:08:18Z s=dcdb118f FINDING Makefile, CHANGELOG.md coverage line learn=none: VERIFIED: make verify exit 0.
2026-11-26T18:08:18Z s=dcdb118f FINDING README.md, ARCH.md, docs/API.md, docs/HOSTING.md, VALIDATION.md, CHANGELOG.md, package.json learn=none: VERIFIED: vae.py prose findings=0.
2026-11-30T14:17:26Z s=76156de1 DONE fp=0993e1c71bb4 cov=91.7% paths=CHANGELOG.md,README.md,SECURITY.md,VALIDATION.md(+4)
2026-11-30T14:17:26Z s=76156de1 FINDING src/client.ts:stored (refresh, logout, logoutAll, changePassword) learn=test: tests/auth.test.mjs 'a client holding a hand-set access token never refreshes, replays or logs out under the stored session'; VERIFY rule security.client-hand-s
2026-11-30T14:17:26Z s=76156de1 FINDING examples/local-demo.mjs:3 learn=none: No gate runs examples/: local-demo listens on fixed port 8080 and needs demo credentials; a rule banning one option string would pin this instance only. Reporte
2026-11-30T14:17:26Z s=76156de1 FINDING SECURITY.md:7 B01/L03 learn=none: Semantic doc drift; no rule kind can check prose meaning against code.
2026-11-30T14:17:26Z s=76156de1 FINDING README.md:1, VALIDATION.md:1 B09 learn=verifier: .vae/checks/version-sync.py via rule docs.version-sync; mutation (README title back to 0.2.0) exits 1, current tree exits 0
2026-11-30T14:17:26Z s=76156de1 FINDING docs/evidence/node26-darwin-e2e.json B09 learn=none: Evidence is copied per release by hand; automating the copy would make make verify write tracked files.
2026-11-30T14:17:26Z s=76156de1 FINDING CHANGELOG.md:0.2.0 section learn=none: Release-note placement depends on publication history, not code.
2026-11-30T14:17:26Z s=76156de1 FINDING CHANGELOG.md:0.3.0 P08 learn=none: Wording precision; caught by reading.
2026-11-30T16:44:12Z s=76156de1 DONE fp=1fe6ad4d54f3 cov=91.7% paths=CHANGELOG.md,README.md,SECURITY.md,VALIDATION.md(+8)
2026-11-30T16:44:12Z s=76156de1 FINDING package.json:peerDependencies.defuss-db, VALIDATION.md:7 B02 learn=none: A release decision; which versions a gate ran with is not recorded in a machine-readable form a rule could compare.
2026-11-30T16:44:12Z s=76156de1 FINDING bun.lock:workspaces.peerDependencies learn=none: bun install keeps it in sync on the next install; no separate invariant to pin.
2026-11-30T16:44:12Z s=76156de1 FINDING Makefile:e2e (pkgroll --clean-dist) under concurrent runs learn=memory: .vae/CLI_GIST.md line: never end a turn while make verify runs in the background; run it in the foreground.
