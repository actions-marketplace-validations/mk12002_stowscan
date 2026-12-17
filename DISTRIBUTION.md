# Stowscan: publishing and promotion playbook

Everything from this folder to a published, open-source project that people find. Do the
parts in order. Anything marked ⬜ needs your account and a click. ✅ is already in the
repository.

| Part | What | Time |
|---|---|---|
| [A](#a-before-you-start) | Accounts, and reports to npm | 1 hour |
| [B](#b-put-the-code-on-github) | Rename the repository and tidy it | 15 min |
| [C](#c-set-up-the-repository) | Set up the repository | 30 min |
| [D](#d-publish-to-pypi) | Publish to PyPI and create the release | 30 min |
| [E](#e-right-after-the-release) | Marketplace, DOI, badges, other channels | 30 min |
| [F](#f-promote-it) | Promote it | Two to three weeks |
| [G](#g-keep-it-alive) | Keep it alive | Ongoing |
| [H](#h-when-something-goes-wrong) | When something goes wrong | |

The times are estimates for a person doing it for the first time.

**The order that matters:** send the npm reports → rename the repository → set up PyPI → tag
→ check the install → only then promote. The README tells people to run
`pip install stowscan`. Until that name is yours on PyPI, someone else could register it, so
do parts B to D in one sitting, soon. Promotion can wait for a good week (F4).

**Where things stood on 17 December 2026:** all of 0.2.0 is on `main` and every check passes
except the website upload, which needs C5. The repository still has its old name, and nothing
is on PyPI.

**This file is public.** Names of malicious packages that are still live belong only in
`private/`, which git ignores.

---

## A. Before you start

### A1. Accounts ⬜

| Account | For | Do |
|---|---|---|
| **GitHub** | Everything | Settings → **Password and authentication** → turn on two-factor authentication. The Marketplace requires it |
| **PyPI** | Publishing | <https://pypi.org/account/register/>, verify the email, turn on two-factor authentication, save the recovery codes |
| **npm** | Reporting malware | <https://www.npmjs.com/signup>, free |
| **Hashnode, LinkedIn, Hacker News, Reddit, Devpost** | Promotion | Create them now and take part a little before you post. Some places limit or distrust brand-new accounts |

### A2. Report the malicious packages ⬜

Stowscan found packages that are live on npm. The names and a ready text for each are in
`private/REPORTS.md`. Do this today. It doesn't depend on the launch, and the clock for the
discovery story (F3) starts when you send them.

**To whom:** npm's security team, through a form on the npm website. GitHub owns npm, and they
are the ones who can remove a package. Don't write to the authors of the packages.

1. Sign in at <https://www.npmjs.com>.
2. Open `https://www.npmjs.com/package/NAME`, with the name from the file. Start with the
   packages in part 1, which are the worst. If the page is gone, npm has already acted: skip it.
3. Click **Report malware** on that page.
4. Paste the matching text from the file and submit. One report for each package.
5. Save the confirmation email, or a screenshot of the form. It proves what you reported and
   when. Write the date next to the entry in `private/REPORTS.md`.

If the button does not work, use <https://www.npmjs.com/support>.

- **Don't install or download the packages.** You only need the web page.
- **Don't name them in public**, not in an issue, a post or a commit, until npm removes them.
- Some are labelled as research or as a test. Describe what the code does and accuse nobody.
- Part 3 of the file isn't malware and doesn't go to npm. It goes to the security team of the
  company it names.

What to do once npm has acted is in [F3](#f3-the-discovery-story-waits).

### A3. Make it yours ⬜

✅ Your name is in `pyproject.toml` (PyPI shows it), `NOTICE`, `CITATION.cff`, `.zenodo.json`,
`action.yml`, the README and the website.

- **Copyright** normally starts when you create something. You don't have to register it. The
  dated commit history on GitHub is your public record, so don't rewrite it.
- ⬜ **ORCID:** register free at <https://orcid.org/register>. It is a permanent number that tells
  you apart from others with the same name. Then add it in two places, with your own number:
  - `CITATION.cff`, below `given-names`: `orcid: "https://orcid.org/0000-0000-0000-0000"`
  - `.zenodo.json`, inside `creators`:
    `{ "name": "Kumar, Mohit", "orcid": "0000-0000-0000-0000" }`
- ⬜ **Employer or university:** if you built this for a job or a course, check their rules on who
  owns it before you publish.
- **What the license allows:** anyone may use, change and sell the code, if they keep the
  copyright and license notices. It does not let them use the name Stowscan as their brand.

### A4. Last checks ⬜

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

### B2. Push the code ✅

Done on 17 December 2026. For later changes, read `git status` before each commit. It must
**not** list `private/`, `paper/` or `stowscan_breakdown/`. All three are in `.gitignore`.

### B3. Look at the checks ⬜

Open the **Actions** tab. After each push or pull request these should be green:

| Check | Proves |
|---|---|
| `test` (five of them) | Linux with Python 3.11, 3.12 and 3.13, plus Windows and macOS |
| `action` | The GitHub Action works, on this repository |
| `build` | The package builds, installs and runs |
| `docs` | The website builds |
| `codeql` | GitHub's own code scan |

The `deploy` job of the `docs` workflow fails until you do C5.

### B4. Close the old Dependabot pull requests ⬜

Ten are open. They aren't needed: the workflows on `main` already use newer versions, and the
Python tools have only a minimum version, so the newest is installed anyway.

**Pull requests** → open each one → **Close pull request**. An empty list looks maintained.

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
- **Issues** → **Labels** → **New label**: add `calibration`, `dependencies` and `ci`, which the
  issue forms and Dependabot use, and `false positive` and `missed malware`. Add
  `good first issue` and `help wanted` if they are missing.
- **Discussions** → **New discussion** → General → title "Scanned something interesting? Tell us
  here." → publish → **Pin discussion** in the right column.

### C5. Website ⬜

1. **Settings** → **Pages** → **Source** → **GitHub Actions**.
2. **Actions** → `docs` → **Run workflow** → branch `main` → **Run workflow**.
3. After a minute or two, open <https://mk12002.github.io/stowscan/>.

Do this after the rename (B1), because the address contains the repository name.

### C6. Protect `main` and the version tags ⬜

**Settings** → **Rules** → **Rulesets** → **New ruleset**.

1. **Branch ruleset** for the default branch: require a pull request (0 approvals, since
   you are alone), require the checks from B3, block force pushes, restrict deletions. To add a
   check, type its name in the search field and pick it from the list. From then on you
   can't push to `main` directly; D5 shows the new way.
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

Checked against the code on 17 December 2026: none of them is done yet.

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

Both files say 16 December 2026. If you release on another day, change it in `CHANGELOG.md`
(`## [0.2.0] - …`) and in `CITATION.cff` (`date-released`). `main` is protected now, so use a
branch:

```sh
git switch -c release/0.2.0
git add CHANGELOG.md CITATION.cff
git commit -m "Set the 0.2.0 release date"
git push -u origin release/0.2.0
```

On GitHub, click **Compare & pull request** → **Create pull request** and wait for the checks.
This also proves that your rules from C6 work.

### D6. Switch on Zenodo, to get a DOI ⬜

A DOI is a permanent link that papers and CVs can cite. Zenodo is run by CERN and free. It
stores a copy of each release and gives it a DOI. That is a dated public record of your work,
but not a proof of ownership or a review of its quality.

**Do this before D7.** Zenodo only sees releases made after you switch it on. It also needs the
new repository name (B1).

1. Go to <https://zenodo.org> → **Log in** → **Log in with GitHub** → allow access.
2. Your name at the top right → **GitHub** → **Sync now**.
3. Find `mk12002/stowscan` and turn its switch on.
4. Nothing more until the release. ✅ `.zenodo.json` holds the title, your name, the license and
   the keywords. Zenodo uses that file and ignores `CITATION.cff`, so change both together.

After D7 has created the GitHub release, continue with E3.

### D7. Merge, tag, publish ⬜

Click **Merge pull request** on the one from D5, then:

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

**Releases** → v0.2.0 → the pencil (**Edit**). Replace the generated text with the contents of
`private/RELEASE_v0.2.0.md` → **Update release**.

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

- **DOI** (if you did D6):
  1. Zenodo → your name → **GitHub** → `mk12002/stowscan`. The release appears within a few
     minutes. If it shows an error, open it to read why.
  2. Open the record and check the title, your name and the license.
  3. There are two DOIs. One is for version 0.2.0 only. The other, under **Cite all versions**,
     covers every release. Use the second one everywhere, so you never have to change it.
  4. Add it to the README, with your number in place of `1234567`:
     ```markdown
     [![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.1234567.svg)](https://doi.org/10.5281/zenodo.1234567)
     ```
  5. Add `doi: 10.5281/zenodo.1234567` to `CITATION.cff`, below `version`. GitHub's **Cite this
     repository** button then shows it.
  6. Add the DOI to your ORCID record (**Works** → **Add** → **Add DOI**), your CV and LinkedIn.

  Each later release gets its own DOI by itself. You do nothing. The README on PyPI shows the
  badge from the next release on.
- **OpenSSF Best Practices:** answer the questions at <https://www.bestpractices.dev>. For a
  security tool this badge is worth the hour.

### E4. Other ways to install ⬜

None of these has to be ready for launch day.

| Where | When | How |
|---|---|---|
| **MCP registry** | Soon. `stowscan mcp` fits lists of servers for coding agents | Follow the publishing guide at <https://registry.modelcontextprotocol.io>. It has to find a line with the server's name in the README on PyPI, so this goes with 0.2.1 |
| **conda-forge** | Any time after PyPI | Run `grayskull pypi stowscan` to write a recipe, fork `conda-forge/staged-recipes`, add it under `recipes/stowscan/` and open a pull request. A volunteer reviews it |
| **Docker image on GHCR** | When someone asks | `Dockerfile` ✅ exists. Publishing it needs a new workflow |
| **Homebrew** | Later | The main collection wants projects people already use |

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

You sent the reports in A2. Now:

1. ⬜ **Once a week, open each package page.** "Not found" or a "security holding package"
   means npm has removed it. Write the date in `private/REPORTS.md`.
2. ⬜ **After two weeks of silence, follow up.** Answer the confirmation email, or write through
   <https://www.npmjs.com/support> with the date of your first report.
3. ⬜ **Look each removed package up** at <https://osv.dev>. If it is there, someone recorded it
   already: note the number and don't claim the find.
4. ⬜ **If it isn't there, add it.** Fork <https://github.com/ossf/malicious-packages>, follow its
   contributing guide to add one report file for each package, and open a pull request. This
   leaves a public record under your GitHub name.
5. ⬜ **Update the story.** Correct anything in `private/LAUNCH_POST.md` that has changed, and
   name only packages that are gone. Say who was first where it wasn't you.
6. ⬜ **Publish** it on Hashnode, then LinkedIn post 6. Add the names to `docs/EVIDENCE.md`,
   which says they will appear once they are gone.

Publishing sooner helps attackers find the code and makes you look careless. Launch without
it. It makes a strong second wave.

### F4. Calendar

Day 0 is when every check in D8 passes **and** people are at work. Choose a Tuesday, Wednesday
or Thursday. Few people read launches over the holidays, so publish to PyPI now and promote in
January. The dates below assume Tuesday, 12 January 2027; move them all together.

| Day | Date | Do |
|---|---|---|
| Before | By 8 January | Ask two friends to install it and tell you where they got stuck. Fix that first |
| −1 | Mon 11 | Read every draft aloud. Open the starter issues (C8). Repeat D8 |
| 0 | Tue 12 | Hashnode 1, then LinkedIn 1 an hour later |
| 1 | Wed 13 | Show HN. Stay at the keyboard for three to four hours |
| 2 | Thu 14 | Fix what people tripped over. Release 0.2.1 if needed |
| 3 | Fri 15 | r/Python, in the format its rules ask for |
| 6 | Mon 18 | LinkedIn 2 |
| 7 | Tue 19 | Hashnode 2. Devpost page |
| 9 | Thu 21 | LinkedIn 3. Pull requests to two "awesome" lists |
| 13 | Mon 25 | Hashnode 3, then LinkedIn 4 |
| 14 | Tue 26 | LinkedIn 5. Write to two newsletters |
| Later | | The discovery story, when npm has acted (F3) |

One channel at a time. If the first reveals a problem, you can fix it before the next.

### How to post in each place

**Hashnode** ⬜ (three articles)

1. Create a blog at <https://hashnode.com>, then **Write**.
2. The comment at the top of each draft lists the title, subtitle, address, tags and cover.
   Copy them into the matching fields.
3. Paste the text from the first paragraph on. The title has its own field.
4. Where the draft says UPLOAD, drag in the PNG file from `private/launch/images/`.
5. Open the preview, click every link, then **Publish**.

**LinkedIn** ⬜ (five posts, the sixth later)

1. **Start a post** → paste one post from `linkedin.md`.
2. Add the picture named above it. Write a short description as its alt text.
3. Put the link to the article or the repository in the post or in the first comment.
4. Answer comments the same day. Add the project to your profile under **Featured**.

**Hacker News** ⬜

1. <https://news.ycombinator.com/submit>. Title: `Show HN: ` and a plain description. URL: the
   repository. Leave the text empty.
2. At once, add a first comment in your own words. `community.md` lists what it should cover.
3. Answer every question, the unfriendly ones too. The same file has the facts for the hard ones.

**r/Python** ⬜

1. Read the sidebar of <https://www.reddit.com/r/Python/> and pick the flair it asks for.
2. Adapt the draft in `community.md`, post it, and stay for the comments.

**Devpost** ⬜

1. Optional, but good for a portfolio: record the two-minute video from the script at the end of
   `devpost.md` and put it on YouTube. Show only the demo files, never real malware.
2. <https://devpost.com> → **Add a new project**. Copy each field from `devpost.md`.
3. Upload the thumbnail and gallery pictures from `private/launch/images/` → publish.

**X, Bluesky or Mastodon** ⬜ (optional): the short post in `community.md`, with its picture.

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

- ⬜ **Awesome lists.** On GitHub, look for `awesome-security`, `awesome-devsecops`,
  `awesome-software-supply-chain-security`, `awesome-mcp-servers`. Fork
  the list, add one line in its format and open a pull request.
  Read each list's rules; some want a minimum age or number of stars.
- ⬜ **Newsletters.** Use the "submit" link or contact address on each site: tl;dr sec, Python Weekly, PyCoder's Weekly, Console.dev. Three
  sentences are enough; `community.md` has them.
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

**When someone reports a false alarm or missed malware:** thank them, add a test that shows the
problem, fix it, release, and tell them in the issue. For missed malware ask for the package name
and version, not the file.

**When Dependabot opens a pull request:** merge it if the checks are green.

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

### A paper on arXiv: later

Not for the launch. A preprint brings few users, and a weak one is hard to take back.

1. Run the malware benchmark again with the final rules, and run GuardDog on the same files. Use
   a rented or GitHub-hosted machine.
2. Write the paper around those results, including what Stowscan misses.
3. Check every reference at its source. arXiv bans authors for a year over clear signs of
   unchecked AI text, such as references that don't exist.
4. Find an endorser. Since January 2026 a university email alone is not enough for a first paper.
   An established arXiv author in the same area, such as a professor, has to endorse you. The
   category is `cs.CR`. The rules are at <https://info.arxiv.org/help/endorsement.html>.
5. Submit. The paper gets its own DOI from arXiv. Link it to the Zenodo one.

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
| Zenodo shows no release | It was switched on after the release. Leave it on; the next release, such as 0.2.1, gets the DOI |
| Someone reports a security hole in Stowscan | Thank them, fix it privately in a draft advisory, release, then publish the advisory |
| Someone says it is snake oil | Link `docs/EVIDENCE.md`, including what it misses, and ask for the sample that got through |

---

## Checklist

```text
NOW
[ ] A1  Accounts and two-factor login
[ ] A2  Reports sent to npm, confirmations saved
[ ] A3  ORCID created and added
[ ] A4  Name still free, checks pass

PUBLISH (one sitting)
[ ] B1  Repository renamed, remote updated
[x] B2  Code pushed
[ ] B4  Old Dependabot pull requests closed
[ ] C1  About box and topics
[ ] C2  Social preview
[ ] C3  Security settings
[ ] C4  Discussions and labels
[ ] C5  Website is up
[ ] C6  Rules for main and v* tags
[ ] D1  Pending publisher on PyPI
[ ] D2  Environment "pypi" with approval
[ ] D5  Release date set, pull request green
[ ] D6  Zenodo on, before the tag
[ ] D7  Merged, tagged, approved
[ ] D8  Clean install works, PyPI page looks right
[ ] E1  Release text
[ ] E2  Marketplace
[ ] E3  Badges, and the all-versions DOI in README and CITATION.cff

PROMOTE (from 12 January)
[ ]     Two friends installed it without help
[ ] C8  Starter issues open
[ ]     Hashnode 1, LinkedIn 1
[ ]     Show HN
[ ]     r/Python
[ ]     LinkedIn 2
[ ]     Hashnode 2, Devpost
[ ]     LinkedIn 3, two awesome lists
[ ]     Hashnode 3, LinkedIn 4
[ ]     LinkedIn 5, two newsletters

LATER
[ ] F3  npm removed the packages (check weekly)
[ ] F3  Records added to ossf/malicious-packages
[ ] F3  Discovery story, LinkedIn 6
[ ] E4  MCP registry, conda-forge
[ ] G   A small release every two weeks
```
