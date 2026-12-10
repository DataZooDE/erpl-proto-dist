# The licence in plain language

> This page summarises the licence to help you understand it. It is **not legal
> advice**, and it does not change or add to the licence. The
> [LICENSE](../LICENSE) file is authoritative; where this page and `LICENSE`
> differ, `LICENSE` applies.

erpl-proto is licensed under the **Business Source License 1.1** (BUSL-1.1),
with DataZoo GmbH as Licensor and the following *Additional Use Grant*:

> You may make production use of the Licensed Work. However, such use is
> restricted to the extent that it cannot be offered to third parties on a
> hosted or embedded basis.

## What you may do

- **Read, copy, modify and use it for anything that is not production**:
  development, testing, evaluation, proofs of concept.
- **Use it in production within your own organisation.** This includes
  building applications that contain erpl-proto (for example an internal tool
  that looks up prices in SAP) and running them in production.
- **Distribute such applications internally**, e.g. roll an internal Windows
  program out to your own employees' workstations.

<!-- TODO(DataZoo): decide and state whether, and how, affiliated or group
     companies of a licensee are covered. Until then this page says nothing
     about them; do not add wording here without that decision. -->

## What needs a commercial licence

**Offering erpl-proto to third parties on a hosted or embedded basis**, for
example:

- a hosted service or SaaS that makes erpl-proto's functionality available to
  other companies (hosted);
- a product, appliance or application that contains erpl-proto and that you
  sell or give to other companies (embedded).

If you are unsure whether your use falls into this category, ask us before you
ship: contact@data-zoo.de. Commercial licences are available from DataZoo GmbH.

## What you must do

- **Ship `LICENSE` with every copy.** The BUSL requires the licence to be
  displayed conspicuously on each copy of the work, including modified copies.
  A program that contains erpl-proto contains a copy of it, so include the
  `LICENSE` file (for example next to the `.exe`, or in the installer and the
  about/licences screen).
- **Keep it on the terms of this licence.** Copies and modified versions you pass
  on remain under the BUSL.

## When it becomes open source

Each released version converts to the **Mozilla Public License 2.0** on its
*Change Date*. `LICENSE` sets the Change Date at five years after the version
is first published; the BUSL terms also say a version converts no later than
the fourth anniversary of its first publicly available distribution. Whichever
comes first applies. From that date, that version may be used under MPL 2.0
only, including uses the Additional Use Grant does not allow today. Later
versions have their own, later Change Dates.

## Third-party components

erpl-proto depends on open-source Rust crates (e.g. `serde`, and optionally
`tokio`, `rustls`, `arrow`), each under its own licence, normally MIT and/or
Apache-2.0. `cargo about` or `cargo license` lists them for your build.

SAP software you use alongside erpl-proto, such as CommonCryptoLib
(`sapcrypto.dll`) from Secure Login Client, is licensed by SAP, not by DataZoo.
erpl-proto does not contain it.
