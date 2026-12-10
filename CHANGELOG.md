# Changelog

## [0.2.0](https://github.com/lauritsk/seam/compare/v0.1.0...v0.2.0) (2026-12-10)


### Features

* **action:** publish a GitHub Action that runs seam scan ([#28](https://github.com/lauritsk/seam/issues/28)) ([465e4d8](https://github.com/lauritsk/seam/commit/465e4d80378ca87e0fabb5fe8ec83091c894583b))
* **check:** say which collector error left a condition unable to decide ([#25](https://github.com/lauritsk/seam/issues/25)) ([2f79959](https://github.com/lauritsk/seam/commit/2f79959958424e8588355a6890aec167f70f0e44)), closes [#8](https://github.com/lauritsk/seam/issues/8)
* **checks:** check mail servers over STARTTLS against an enforced MTA-STS policy ([#26](https://github.com/lauritsk/seam/issues/26)) ([298f05f](https://github.com/lauritsk/seam/commit/298f05f613039c40fd701991d69780f38a6c459f))
* **checks:** check mail servers' DANE TLSA records against the live certificate ([#32](https://github.com/lauritsk/seam/issues/32)) ([7a21f2c](https://github.com/lauritsk/seam/commit/7a21f2c09e96ddde499030cd83858abd2b023742))
* **checks:** flag CNAMEs to hosting service sites that nobody has claimed ([#24](https://github.com/lauritsk/seam/issues/24)) ([ecc5780](https://github.com/lauritsk/seam/commit/ecc578075c09a5f365d6262ed7822676a3798ba4))
* **checks:** flag hostnames whose servers offer different TLS versions ([#22](https://github.com/lauritsk/seam/issues/22)) ([bd4d0c7](https://github.com/lauritsk/seam/commit/bd4d0c7fdc4e9c1130a4461c7014676b4cc12999)), closes [#7](https://github.com/lauritsk/seam/issues/7)
* **checks:** flag hostnames whose servers use certificates from different CAs ([#23](https://github.com/lauritsk/seam/issues/23)) ([1ba637b](https://github.com/lauritsk/seam/commit/1ba637becad998fcf1167515cf91425457f95717))
* **checks:** flag servers that offer nothing newer than TLS 1.1 ([#15](https://github.com/lauritsk/seam/issues/15)) ([4667ac7](https://github.com/lauritsk/seam/commit/4667ac754131c3e33213c56ba8e0fa68a66e62c8)), closes [#6](https://github.com/lauritsk/seam/issues/6)
* **cli:** write SARIF output for GitHub code scanning ([#21](https://github.com/lauritsk/seam/issues/21)) ([fb1afe1](https://github.com/lauritsk/seam/commit/fb1afe14708148102e166173b888e5b5ab0aa63e))
* **release:** publish SHA256SUMS with each release ([#20](https://github.com/lauritsk/seam/issues/20)) ([0e58582](https://github.com/lauritsk/seam/commit/0e58582893fd6cd76728cd2c131ddd02239923ec)), closes [#13](https://github.com/lauritsk/seam/issues/13)


### Bug Fixes

* **ccadb:** drop empty CAA domains from the CA table ([#17](https://github.com/lauritsk/seam/issues/17)) ([b713252](https://github.com/lauritsk/seam/commit/b713252ef1cf9a5a5a493a43348f3dc1780b74f2))
* **ci:** keep the failing action test's SARIF report from being removed ([#30](https://github.com/lauritsk/seam/issues/30)) ([442c3f0](https://github.com/lauritsk/seam/commit/442c3f079b7432abe050336bb41e84db5a951b7c))
* **collect:** count a redirect to an upper-case HTTPS URL as an upgrade ([#16](https://github.com/lauritsk/seam/issues/16)) ([7075062](https://github.com/lauritsk/seam/commit/70750629655f929b5a33f56ba4bd4b46fac0180a))
* **release:** attach binaries to a draft release before publishing it ([#31](https://github.com/lauritsk/seam/issues/31)) ([350fc8f](https://github.com/lauritsk/seam/commit/350fc8fbd32a5d89bd9c8edbe70b411f70832bc8)), closes [#27](https://github.com/lauritsk/seam/issues/27)

## 0.1.0 (2026-12-10)


### Features

* **check:** add the check engine and the first check ([f577c89](https://github.com/lauritsk/seam/commit/f577c89c83ca9538cbb1cb330f084a34f4e45289))
* **checks:** add a check for CNAMEs that point to missing names ([31bc8d4](https://github.com/lauritsk/seam/commit/31bc8d4a098dc2b35b74ccdce1fee6aa6c623311))
* **checks:** add certificate hostname and expiry checks ([fffc378](https://github.com/lauritsk/seam/commit/fffc378c6ae1f1dba7a56974222feec8648fa14f))
* **check:** say why a check could not decide ([fcc476d](https://github.com/lauritsk/seam/commit/fcc476d0dc1c74a90b2a75ae48164be8195a40fb))
* **checks:** check for a DMARC policy that does not block spoofed mail ([e48620b](https://github.com/lauritsk/seam/commit/e48620b5b42d7b771fcb9dc134657ddfa7b18a48))
* **checks:** check for missing, duplicate, or allow-all SPF records ([a4f363a](https://github.com/lauritsk/seam/commit/a4f363a6df595984bf7e2bdea88a3066c3f25ea9))
* **cli:** add --version, set at build time through bake ([81ac694](https://github.com/lauritsk/seam/commit/81ac694b03b46aab8a2333dfadde439a67339a18))
* **cli:** add the seam scan command and reports ([d72267a](https://github.com/lauritsk/seam/commit/d72267a18645d3b464493d5c4524cce7907215fa))
* **cli:** compare a scan with a baseline to alert only on new failures ([e0b1e72](https://github.com/lauritsk/seam/commit/e0b1e728d2113e28337a5126c002c9a55fa5c2f4))
* **cli:** discover subdomains from Certificate Transparency with --ct ([277b8b8](https://github.com/lauritsk/seam/commit/277b8b809baa807696977bce19ef5ecabde5a1af))
* **cli:** exit with status 2 when a check fails ([de7caab](https://github.com/lauritsk/seam/commit/de7caabc4593663aec533d3c88728234debf5491))
* **cli:** follow common conventions for flags, outputs, and exit status ([cdd93a3](https://github.com/lauritsk/seam/commit/cdd93a365a6006686298172a0f6b357670273523))
* **cli:** list only failures and unknown results by default ([af71987](https://github.com/lauritsk/seam/commit/af71987116842f4d6ace70bb0c95275a5cdc52cb))
* **cli:** read stdin, add --fail-on, and default the resolver port ([c33e7b8](https://github.com/lauritsk/seam/commit/c33e7b85e4bb3009a473e0beb50d4d034fb5d423))
* **cli:** run custom checks from a directory with -checks ([66e5f90](https://github.com/lauritsk/seam/commit/66e5f9095814daa98192449f6ba7bc373a73430c))
* **collect:** collect DNS and TLS facts ([0cc951f](https://github.com/lauritsk/seam/commit/0cc951ffe15b2aa2e229c5b966d2d9a4cab20789))
* **collect:** collect HTTP behavior and add redirect and HSTS checks ([67b7d31](https://github.com/lauritsk/seam/commit/67b7d314151f55206e69edb84da5b057673a6baa))
* **collect:** collect mail security policies and add three mail checks ([19bce0c](https://github.com/lauritsk/seam/commit/19bce0c312786b7a5177ae8eff0323b9ce30139e))
* **collect:** identify certificate issuers with CCADB data ([08fb2c3](https://github.com/lauritsk/seam/commit/08fb2c30d4555755fd8e20e929d5d8bb144a5269))
* **derive:** derive the effective CAA policy ([c773445](https://github.com/lauritsk/seam/commit/c773445dc159f6b0d9c286cba5c35e1a5f031324))
* **graph:** add the scan graph ([6e49024](https://github.com/lauritsk/seam/commit/6e4902499ef114b034e6dc0d40578a731e442ea6))
* **report:** separate passed checks and show skipped addresses ([c6fa86e](https://github.com/lauritsk/seam/commit/c6fa86e04ae5af260dc86512ca8ab81899b44964))
* **report:** support dark mode, small screens, and screen readers ([a067e44](https://github.com/lauritsk/seam/commit/a067e44138aacb7bc6f19f82e776fc004eff352d))


### Bug Fixes

* **check:** show collector errors without Go's wrapping ([b4228b0](https://github.com/lauritsk/seam/commit/b4228b0c8268a8195e480e7664b7c9a6c7bfa926))
* **cli:** accept only plain hostnames as scan targets ([2336701](https://github.com/lauritsk/seam/commit/23367013147ca46c17355cc7bcb14fa8731a14a3))
* **collect:** skip IPv6 endpoints when this machine has no IPv6 route ([604fb84](https://github.com/lauritsk/seam/commit/604fb8403bece2499f914909d17fbaf0f630107f))


### Performance Improvements

* **cli:** scan targets in parallel ([765c57a](https://github.com/lauritsk/seam/commit/765c57ab2b3226ff45f5b8a4223bb27eaa6186b4))


### Documentation

* prepare the first Seam release ([#3](https://github.com/lauritsk/seam/issues/3)) ([6f355d0](https://github.com/lauritsk/seam/commit/6f355d0b0365ef989ee0fe6e95f7d4894f8e038a))
