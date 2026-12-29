# Security policy

This page says what counts as a security report for the AI Agent Threat Matrix, where a
private report goes, and what the reporter can expect afterwards. For the route a correction
takes it links [GOVERNANCE.md](GOVERNANCE.md) and [CONTRIBUTING.md](CONTRIBUTING.md) and does
not restate them, so a change there needs no change here.

## What counts as a security report

A security report is a finding that could mislead or harm someone who consumes this
repository, and that should not be discussed in public before it is corrected. Two kinds of
finding qualify.

- A flaw in a script under [scripts/](scripts/). Examples are a script that does something
  its caller did not ask for when it reads a crafted input, and a check that passes on
  content it exists to refuse.
- A flaw in a published data file, such as [matrix.json](matrix.json), the bundle under
  [stix/](stix/) or a file under [crosswalks/](crosswalks/). An example is a technique
  record that names a control which does not stop the technique, so that a consumer who
  relies on the record is left exposed.

Everything else is an ordinary correction and takes the public route. An error in a
technique description, an evidence citation or a cross-reference mapping that can be
discussed in the open is filed as an issue, as
["Reporting Errors"](CONTRIBUTING.md#reporting-errors) in CONTRIBUTING.md describes.
["How a change is proposed"](GOVERNANCE.md#how-a-change-is-proposed) in GOVERNANCE.md says
which changes need an issue first and which are a pull request directly. A new technique, or
new evidence for an existing one, is a contribution and not a security report: propose it
with the [technique submission form](.github/ISSUE_TEMPLATE/technique-submission.yml).

When you cannot tell which of the two a finding is, report it privately.

## How to report privately

Do not put the details of a security report in a public issue or pull request. Send the
report to the contact that the organization's GOVERNANCE.md names under
["Contact"](https://github.com/opena2a-standards/.github/blob/main/GOVERNANCE.md#contact).

That contact is the only channel other than a public issue that the pages of this repository
name. ["Who decides"](GOVERNANCE.md#who-decides) in GOVERNANCE.md sends a question that it
does not answer to an issue in this repository or to that contact, and an issue is public.
This page links the contact and does not copy it, so the address is read where the
organization maintains it.

The organization also keeps a
[security policy](https://github.com/opena2a-standards/.github/blob/main/SECURITY.md) that is
the default for each of its repositories with no SECURITY.md of its own. This page takes the
place of that default for this repository. The default's list of what a report should
contain is a good guide to what to send here: the file and the technique id or script
concerned, the commit you read, what is wrong, and a way to observe it.

## What to expect next

This page promises only what the pages it links already state.

- **Who decides.** OpenA2A decides what enters the matrix, and the maintainers of record are
  the members of the `opena2a-standards` organization, as
  ["Who decides"](GOVERNANCE.md#who-decides) states.
- **How a correction lands.** A correction takes the same route as any other change. One
  that touches normative content carries an entry in `CHANGELOG.md` and a version step, as
  ["How a change is proposed"](GOVERNANCE.md#how-a-change-is-proposed) and
  ["The version rule"](GOVERNANCE.md#the-version-rule) state. A technique that turns out not
  to belong is deprecated and its id stays, as
  ["Technique ids are permanent"](GOVERNANCE.md#technique-ids-are-permanent) states.
- **When consumers see it.** A release is complete only when the registry serves the
  corrected `matrix.json`, as
  ["Publication and the drift check"](GOVERNANCE.md#publication-and-the-drift-check) states.
  Until then a consumer of the registry still reads the earlier content.
- **Credit.** ["Contributor credit"](CONTRIBUTING.md#contributor-credit) in CONTRIBUTING.md
  says when a correction that changes published content is credited and how to decline the
  credit. It records each credit against an issue or a pull request and does not say how a
  report that arrived privately is credited, so say in the report how you want to be named.
- **Timing of disclosure.** The ["Code of Conduct"](CONTRIBUTING.md#code-of-conduct) in
  CONTRIBUTING.md asks that contributions respect coordinated disclosure timelines. No page
  in this repository sets a timeline for a report made here.
  [Block C](docs/cna/application-package.md#block-c-prereq-checklist) of the CNA package
  names the address of a disclosure and embargo policy and leaves open whether the policy is
  published there, so this page states no embargo terms.
- **Response time.** No page in this repository states a response time, and this page adds
  none.
- **CVE ids.** The [CNA package](docs/cna/application-package.md) is preparation for an
  application that has not been filed, as its first paragraph states. A report made here is
  not a request for a CVE id.

## Checking this page

`python3 -m pytest -q tests/test_security_policy.py` fails when this page is missing, when
it has no section on how to report, when a relative link on it names a file that does not
exist or a heading fragment that names no heading, and when it writes out an email address
that none of GOVERNANCE.md, CONTRIBUTING.md and the pages under `docs/cna/` names.
`python3 scripts/check_docs_prose.py` checks its prose with the other pages.
