# Stowscan: publishing and promotion playbook

Everything from this folder to a published, open-source project that people find. Do the
parts in order. Anything marked ⬜ needs your account and a click. ✅ is already in the
repository.

| Part | What | Time |
|---|---|---|
| [A](#a-before-you-start) | Before you start | 10 min |
| [B](#b-put-the-code-on-github) | Put the code on GitHub | 30 min |
| [C](#c-set-up-the-repository) | Set up the repository | 30 min |
| [D](#d-publish-to-pypi) | Publish to PyPI and create the release | 30 min |
| [E](#e-right-after-the-release) | Marketplace, DOI, badges, other channels | 30 min |
| [F](#f-promote-it) | Promote it | Two to three weeks |
| [G](#g-keep-it-alive) | Keep it alive | Ongoing |
| [H](#h-when-something-goes-wrong) | When something goes wrong | |

The times are estimates for a person doing it for the first time.

**The order that matters:** rename the repository → set up PyPI → merge → tag → check the
install → only then promote. The README tells people to run `pip install stowscan`. Until
that name is yours on PyPI, someone else could register it, so do parts B to D in one sitting.

---

## A. Before you start

- ⬜ **GitHub:** turn on two-factor authentication. The Marketplace requires it.
- ⬜ **PyPI:** create an account at <https://pypi.org/account/register/>, verify the email and
  turn on two-factor authentication. Save the recovery codes.
- ⬜ **Check that the name is free:** <https://pypi.org/project/stowscan/> must say "not found".
  It did on 17 December 2026.
- ⬜ **Run the checks:**
  ```sh
  python -m pytest -q
  python -m ruff check .
  python -m mypy
  python -m mkdocs build --strict
  ```

What you are shipping ✅

| | |
|---|---|
| PyPI name, command and import | `stowscan` |
| Version | `0.2.0`, set in `src/stowscan/__init__.py` and repeated in `CITATION.cff` |
| Python | 3.11 or newer |
| Dependencies | None |
| License | Apache-2.0, with `NOTICE` for the bundled package lists |

---

## B. Put the code on GitHub

### B1. Rename the repository ⬜

GitHub → the repository → **Settings** → **Repository name** → `stowscan` → **Rename**.

```sh
git remote set-url origin https://github.com/mk12002/stowscan.git
git remote -v
```

Do this before the first release:

- PyPI checks the repository name when it accepts a release.
- GitHub redirects web and git links after a rename, but **not** `uses:` lines of an Action
  and **not** GitHub Pages addresses. Today nobody depends on either.
- Never create a new repository under the old name. That would break the redirects.

Renaming your local folder is optional.

### B2. Commit the last changes on a branch ⬜

Most of 0.2.0 is on `main` already, pushed on 17 December 2026. What remains is this guide,
the README links that PyPI needs, the license details and the social preview.

```sh
git switch -c release/0.2.0
git add -A
git status
```

Read the list before you commit. It must **not** contain `private/`, `paper/` or
`stowscan_breakdown/`. All three are in `.gitignore`.

```sh
git commit -m "Prepare the 0.2.0 release"
git push -u origin release/0.2.0
```

### B3. Open a pull request ⬜

GitHub shows a **Compare & pull request** button. Open it and wait for the checks. They
all passed on `main` on 17 December. Only `docs` → `deploy` failed, because Pages is not
switched on yet (C5).

| Check | Proves |
|---|---|
| `test` (five of them) | Linux with Python 3.11, 3.12 and 3.13, plus Windows and macOS |
| `action` | The GitHub Action works, on this repository |
| `build` | The package builds, installs and runs |
| `docs` | The website builds |
| `codeql` | GitHub's own code scan |

**Do not merge yet.** Finish part C and D1 first, so that merging and publishing happen
together.

### B4. Close the old Dependabot pull requests ⬜

Ten are open for versions this release already updates. After the merge, Dependabot closes
most of them by itself. Close the rest by hand. An empty list looks maintained.

---

## C. Set up the repository

### C1. About box ⬜

Repository page → the gear next to **About**.

- **Description:** `Is this repository safe to open, install and build? Offline supply-chain scanner for npm, PyPI, Go and Cargo.`
- **Website:** `https://mk12002.github.io/stowscan/` (works after C5)
- **Topics:** `security` `supply-chain-security` `malware-detection` `typosquatting`
  `dependency-confusion` `npm` `pypi` `golang` `rust` `python` `cli` `static-analysis`
  `github-actions` `sarif` `devsecops` `mcp-server`

Both fields are empty today, so GitHub search has almost nothing to match.

### C2. Social preview ⬜

**Settings** → **Social preview** → **Edit** → **Upload an image** →
`docs/images/social-preview.png`. ✅ It is 1280 × 640 and under 1 MB, as GitHub asks. This
picture appears when someone shares the link.

### C3. Security settings ⬜

**Settings** → **Advanced Security**. Turn on:

- **Private vulnerability reporting.** `SECURITY.md` and the issue form send people there.
  Until it is on, that link does not work.
- **Dependabot alerts** and **security updates**
- **Secret scanning** and **push protection**

CodeQL and OpenSSF Scorecard run from workflow files ✅. Leave CodeQL's "default setup" off,
because the two conflict.

### C4. Discussions and labels ⬜

- **Settings** → **General** → **Features** → tick **Discussions**. The issue form links there.
- Add the labels `good first issue`, `help wanted`, `false positive` and `missed malware`.
- Pin one discussion: "Scanned something interesting? Tell us here."

### C5. Website ⬜

**Settings** → **Pages** → **Source** → **GitHub Actions**. The `docs` workflow publishes the
site on the next merge to `main`.

### C6. Protect `main` and the version tags ⬜

**Settings** → **Rules** → **Rulesets** → **New ruleset**.

1. **Branch ruleset** for the default branch: require a pull request (0 approvals, since
   you are alone), require the checks from B3, block force pushes, restrict deletions.
2. **Tag ruleset** for `v*`: restrict creations, updates and deletions, with **Repository
   admin** in the bypass list. A version tag publishes to PyPI, so only you should be able
   to create one.

### C7. Check the result ⬜

**Insights** → **Community Standards** should be complete. ✅ The license, code of conduct,
contributing guide, security policy, issue forms and pull request template all exist.

### C8. Open five starter issues ⬜

People who like a project look for a way in. Ready to paste, label `good first issue`:

1. **Detect `curl | sh` in Makefiles.** "Stowscan reads npm, Python, Go and Cargo hooks. A
   `Makefile` target that downloads and runs a script is not read. Start in
   `src/stowscan/ecosystems/hooks.py`."
2. **Read `.gitmodules` for odd hosts.** "Report a submodule that points to a plain IP
   address or an `http://` link. Start in `src/stowscan/rules/repo.py`."
3. **Add a GitLab CI example that posts the Markdown report.** "Extend `docs/guide/ci.md`."
4. **Report the rule's documentation link in the text output.** "Each finding could end with
   a link to its section in `docs/rules.md`. Start in `src/stowscan/emitters/text_emitter.py`."
5. **Support `composer.lock`.** "PHP files are listed as not covered. `CONTRIBUTING.md`
   describes how to add an ecosystem. A parser without rules is a good first step."

Check each against the current code first, and drop any that is already done.

---

## D. Publish to PyPI

Publishing uses **Trusted Publishing**: PyPI accepts files from one workflow in one
repository. You never create or store a password or token. ✅ `release.yml` is ready for it.

### D1. Tell PyPI to expect you ⬜

<https://pypi.org/manage/account/publishing/> → add a **pending publisher** for GitHub:

| It asks for | Enter |
|---|---|
| PyPI project name | `stowscan` |
| Owner | `mk12002` |
| Repository name | `stowscan` |
| Workflow name | `release.yml` |
| Environment name | `pypi` |

Every value must match exactly. **A pending publisher does not reserve the name.** The name
becomes yours with the first upload.

### D2. Require your approval for each upload ⬜

GitHub → **Settings** → **Environments** → **New environment** → `pypi`:

- **Required reviewers:** add yourself. Leave "Prevent self-review" off.
- **Deployment branches and tags:** selected → add the tag rule `v*`.

Nothing reaches PyPI now until you press a button.

### D3. Try the package on your computer ⬜

```sh
python -m venv ../try
../try/Scripts/python -m pip install build twine     # macOS and Linux: ../try/bin/python
../try/Scripts/python -m build --outdir ../try/dist
../try/Scripts/python -m twine check ../try/dist/*   # expect PASSED twice
../try/Scripts/python -m pip install --no-index --find-links ../try/dist stowscan
../try/Scripts/stowscan version                      # expect: stowscan 0.2.0
../try/Scripts/stowscan check npm express expresz    # expect: known, suspicious
```

Delete the `try` folder afterwards. This passed on 17 December 2026.

### D4. Rehearse on TestPyPI (optional) ⬜

TestPyPI is a separate site with its own account. Create a token at
<https://test.pypi.org/manage/account/token/>, then:

```sh
../try/Scripts/python -m twine upload --repository testpypi ../try/dist/*
```

Look at how the README appears on <https://test.pypi.org/project/stowscan/>. Delete the token
when you finish.

### D5. Set the date ⬜

Write the real release date in `CHANGELOG.md` (`## [0.2.0] - …`) and in `CITATION.cff`
(`date-released`). Commit to the branch.

### D6. Switch on Zenodo first, if you want a DOI ⬜

A DOI lets people cite the tool. Sign in at <https://zenodo.org> with GitHub → **GitHub** →
turn on `mk12002/stowscan`. Zenodo only sees releases made **after** this. ✅ `.zenodo.json`
holds the details.

### D7. Merge, tag, publish ⬜

Merge the pull request, then:

```sh
git switch main
git pull
git tag v0.2.0
git push origin v0.2.0
```

Open **Actions** → `release`. It checks that the tag matches the version, builds, records
where the files were built, and then **waits for you**: **Review deployments** → `pypi` →
**Approve and deploy**. Afterwards it creates the GitHub release.

**A version number can be used once.** You can never upload a different 0.2.0, even after
deleting it.

### D8. Check it as a stranger would ⬜

```sh
python -m venv ../check
../check/Scripts/python -m pip install stowscan
../check/Scripts/stowscan version
```

- <https://pypi.org/project/stowscan/> shows the README, the pictures load, and the links work
- `uvx stowscan version` works, if you have uv
- The website opens
- A test repository with the Action from the README turns green

Do not promote anything before all of these pass.

---

## E. Right after the release

### E1. Release text ⬜

**Releases** → v0.2.0 → **Edit**. Replace the generated text with
`private/RELEASE_v0.2.0.md`.

### E2. GitHub Marketplace ⬜

In the same edit screen, tick **Publish this Action to the GitHub Marketplace**. Accept the
developer agreement if asked. Primary category **Security**, second **Continuous
integration**. GitHub lists it at once, without a review. If it refuses the name, change
`name:` in `action.yml` and release 0.2.1.

### E3. Badges ⬜

Add to the README once they work:

```markdown
[![PyPI](https://img.shields.io/pypi/v/stowscan)](https://pypi.org/project/stowscan/)
```

- **DOI:** copy the badge from Zenodo and add `doi:` to `CITATION.cff`.
- **OpenSSF Best Practices:** answer the questions at <https://www.bestpractices.dev>. For a
  security tool this badge is worth the hour.

### E4. Other ways to install ⬜

| Where | When |
|---|---|
| **conda-forge** | Any time after PyPI. Open a pull request to `conda-forge/staged-recipes` |
| **Docker image on GHCR** | When someone asks. `Dockerfile` ✅ exists, publishing it does not |
| **Homebrew** | Later. The main collection wants projects people already use |
| **MCP registries** | Soon. `stowscan mcp` fits lists of servers for coding agents |

---

## F. Promote it

### F1. What to say

**One sentence:** *Stowscan tells you whether a repository is safe to open, install and
build, before you do it.*

**What makes people stop scrolling**, strongest first:

1. A folder can run code when you open it in your editor. (`docs/images/demo-open.svg`)
2. One changed link in a lockfile installs another package, and the review looks clean.
   (`docs/images/demo-diff.svg`)
3. It was tested on 1,200 real malicious packages, and the misses are published too.

**Numbers you may use, with their limits.** Never shorten them in a way that drops the limit.

| Say | Not |
|---|---|
| "Of held-out malicious packages that run code at install, it flagged 84% to 95%, depending on the group" | "Detects 95% of malware" |
| "7 alarms on 737 popular clean packages" | "No false positives" |
| "Of 6,687 new packages, one got the top alarm, and it was malware. Amazon had reported it first" | "Discovered new malware" |
| "I have not benchmarked it against other tools" | "Better than GuardDog" |

The detection figures were measured just before the last rule changes. `docs/EVIDENCE.md`
says so. Security readers check claims, and one inflated number costs you all the others.

### F2. Your drafts

They are in `private/launch/`, which git ignores. Change them until they sound like you.

| File | For |
|---|---|
| `hashnode-1-launch.md` | The main article. Everything else links to it |
| `hashnode-2-typosquatting.md` | How lookalike names work. No sales talk |
| `hashnode-3-install-scripts.md` | Three real attacks, read line by line |
| `linkedin.md` | Six posts and when to use each |
| `devpost.md` | The project page, field by field |
| `community.md` | Hacker News, Reddit, short posts, and answers to hard questions |
| `../LAUNCH_POST.md` | The discovery story. **Locked**, see F3 |

The covers for the three articles are in `docs/images/blog/` ✅ (1600 × 840).

### F3. The discovery story waits

`private/REPORTS.md` has reports for packages that are live on npm.

1. ⬜ Send them now. They do not depend on the launch.
2. ⬜ Keep the confirmation emails.
3. ⬜ Wait until npm removes the packages. Check the pages once a week, and follow up after
   two weeks of silence.
4. ⬜ Add them to the public database through `github.com/ossf/malicious-packages`. This gives
   you a public record with your name.
5. Only then publish `LAUNCH_POST.md` and LinkedIn post 6.

Publishing sooner helps attackers find the code and makes you look careless. Launch without
it. It makes a strong second wave.

### F4. Calendar

Day 0 is when every check in D8 passes. Choose a Tuesday, Wednesday or Thursday.

| Day | Do |
|---|---|
| −1 | Read every draft aloud. Open the starter issues. Ask two friends to install it and tell you where they got stuck |
| 0 | Hashnode 1, then LinkedIn 1 an hour later |
| 1 | Show HN. Stay at the keyboard for three to four hours |
| 2 | Fix what people tripped over. Release 0.2.1 if needed |
| 3 | r/Python, in the format its rules ask for |
| 5 | LinkedIn 2 |
| 7 | Hashnode 2. Devpost page |
| 9 | LinkedIn 3. Pull requests to two "awesome" lists |
| 12 | Hashnode 3, then LinkedIn 4 |
| 14 | LinkedIn 5. Write to two newsletters |
| Later | The discovery story, when npm has acted |

One channel at a time. If the first reveals a problem, you can fix it before the next.

### F5. Rules of each place

Checked in December 2026. Read them again on the day you post.

| Place | What matters |
|---|---|
| **Hacker News** | Title starts with `Show HN:`. Link to the repository, not an article. It asks people **not to post AI-written or AI-edited text**, so write the post and every comment yourself. `community.md` gives you facts, not sentences. Never ask for votes |
| **r/Python** | Read the sidebar first; I could not open it. Showcase posts have asked for three parts: what it does, who it is for, how it compares |
| **r/netsec, r/devops, r/node** | Read the self-promotion rules first. Share an article that teaches something |
| **r/opensource** | **Do not post.** Reported to ban projects that use AI or were made with it since October 2026 |
| **Lobsters** | By invitation. New members may not post their own work for 70 days |
| **Hashnode** | AI help is allowed and you are responsible for the text. Accounts used mainly for self-promotion are not welcome, so keep articles 2 and 3 educational |
| **DEV** | Say that AI helped, anywhere in the article. Pure promotion is not allowed. Articles 2 and 3 fit, article 1 is borderline |
| **LinkedIn** | Add the picture itself, not only a link. Answer comments on the same day |
| **Product Hunt** | Starts at 12:01 a.m. Pacific time. Ask for feedback, never for votes. Developers are a small part of the audience, so this is optional |
| **Devpost** | Built for hackathons. For a hackathon, check whether existing projects may enter |

When you post an article in a second place, set its **original URL** (canonical link) to the
Hashnode one. In Hashnode the setting is under "Are you republishing?".

**About AI.** Parts of Stowscan and these drafts were written with an AI assistant. If someone
asks, say so plainly and point to the tests and the evidence. Hiding it is the only thing
that would hurt.

### F6. Slow channels that last

- ⬜ **Awesome lists.** Look for `awesome-security`, `awesome-devsecops`,
  `awesome-software-supply-chain-security`, `awesome-mcp-servers`. One line, in their format.
  Read each list's rules; some want a minimum age or number of stars.
- ⬜ **Newsletters.** tl;dr sec, Python Weekly, PyCoder's Weekly, Console.dev. Three
  sentences: what it is, why it is different, the link.
- ⬜ **OpenSSF Slack**, in the supply-chain channels. Take part before you share.
- ⬜ **Talks.** A local Python or security meetup. The "folder that runs code" demo takes
  five minutes and needs no slides.
- ⬜ **Answer questions** where people ask "is this npm package safe?". Help first, and mention
  the tool only when it is the answer.

### F7. Never

- Buy stars, trade stars or ask for upvotes.
- Post the same text in five places within an hour.
- Attack another tool. Their authors are the people you want on your side.
- Argue with someone who reports a false alarm. Thank them and turn it into a test.

---

## G. Keep it alive

**First month:** answer every issue within a day, even with only "I can reproduce this".

**Every two weeks:** one small release. Refresh the data, fix reported false alarms, name the
people who helped in the changelog. `docs/RELEASING.md` has the steps.

**Watch:**

| Number | Where | Tells you |
|---|---|---|
| Visitors and where they came from | **Insights** → **Traffic** (14 days only, so save it weekly) | Which channel works |
| Downloads | <https://pypistats.org/packages/stowscan> | Use, though robots inflate it |
| Issues from strangers | Issues | The best sign of real use |
| Repositories using the Action | Code search: `mk12002/stowscan@` | Teams that rely on it |

Stars measure attention. One team that keeps the Action on is worth more than a hundred stars.

**Next steps that would convince security people:** the same benchmark for other scanners, and
a fresh run of the malware benchmark. Run both on a rented or GitHub-hosted machine, never on
your own computer, because the samples are live malware.

---

## H. When something goes wrong

| Problem | Do |
|---|---|
| `release` says the tag does not match | `git push origin :v0.2.0`, `git tag -d v0.2.0`, fix the version, tag again |
| PyPI says `invalid-publisher` | Compare all five values in D1 with the repository. Usually the repository name or the environment |
| PyPI says the file already exists | That version is used up. Raise it to 0.2.1 |
| The name was taken meanwhile | Stop. Do not release under a similar name in a hurry. If it is squatting, PyPI has a process (PEP 541), which is slow |
| The upload never starts | It waits for your approval: **Actions** → the run → **Review deployments** |
| PyPI worked but the GitHub release did not | Re-run only the failed job |
| A bad version is out | PyPI → the project → **Yank**. People who pinned it can still install it; nobody else gets it. Then release a fix |
| The website shows 404 | C5 was not set when you merged. Set it, then run the `docs` workflow by hand |
| Someone reports a security hole in Stowscan | Thank them, fix it privately in a draft advisory, release, then publish the advisory |
| Someone says it is snake oil | Link `docs/EVIDENCE.md`, including what it misses, and ask for the sample that got through |

---

## Checklist

```text
[ ] Two-factor login on GitHub and PyPI
[ ] Reports sent to npm (private/REPORTS.md)
[ ] Repository renamed, remote updated
[ ] Branch pushed, pull request green
[ ] About, topics, social preview, security settings, Discussions, Pages
[ ] Rules for main and v* tags
[ ] Pending publisher on PyPI, environment "pypi" with approval
[ ] Zenodo on (optional)
[ ] Release date set, merged, tagged, approved
[ ] Clean install works, PyPI page looks right, website is up
[ ] Release text and Marketplace
[ ] Hashnode 1, LinkedIn 1, Show HN
```
