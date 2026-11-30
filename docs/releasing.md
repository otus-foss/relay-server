# Releasing

For maintainers of this repository. Self-hosters do not need this page, except to see what the
signatures in [Verify what you run](self-hosting.md#verify-what-you-run) rest on.

## Cut a release

1. Pick a commit on `main` whose checks passed.
2. Tag it and push the tag. The name is `v`, then a semantic version:

   ```sh
   git tag -s v1.2.3 <commit> -m v1.2.3
   git push origin v1.2.3
   ```

   A pre-release is `v1.2.3-rc.1`. Any other name that starts with `v` and a digit starts the
   workflows and fails them.
3. Two workflows start. `release.yml` builds the binaries, the checksums and the SBOMs, signs
   the checksums and publishes a GitHub release. `docker.yml` builds the image for amd64 and
   arm64, pushes it by digest, scans both platforms, signs the digest, attaches the SBOMs, and
   only then moves the tags.
4. Approve both runs in the `release` environment, if reviewers are set.
5. Check the result with the commands in
   [Verify what you run](self-hosting.md#verify-what-you-run).

Image tags: `v1.2.3` gives `1.2.3`. It also gives `1.2` if it is the newest `1.2.x`, and
`latest` if it is the highest version of all, so a fix for an older release line moves neither
back. A pre-release gets only its own version. A push to `main` gives `main` and
`sha-<commit>`. Push two release tags one after the other, not together: each run decides about
`latest` from the tags that exist when it starts.

Never move or delete a pushed version tag. Make a new version instead.

## Settings the signatures rest on

Signing is keyless: the signature says which workflow file of this repository ran, and for
which branch or tag. A tag carries its own copy of the workflow files. So the checks inside
the workflows (the commit is on `main`, the tests, the scan) only bind someone who cannot push
a tag. Whoever can push a version tag can tag a commit with a changed workflow and get a
signature that verifies. The repository settings below are what prevents that. Set all of them
before the first release, and check them again after any change of plan or visibility.

Some of these are not offered for a private repository on every plan. Set those as soon as the
repository is public or the plan allows, and until then treat everyone with write access as
able to release.

1. **Tag ruleset** (Settings, Rules, Rulesets, new tag ruleset). Target the tags `v*`.
   Restrict creations, updates and deletions, and put only the maintainers who may release on
   the bypass list. This is the control that matters most: it decides who can produce a signed
   release, and it keeps a published tag from moving.
2. **Branch ruleset for `main`**. Require a pull request with an approving review and the CI
   checks, and block force pushes and deletions. The workflows publish only commits on `main`,
   so this is what makes "on `main`" mean "reviewed".
3. **Environment `release`** (Settings, Environments). The `publish` job of `docker.yml` and
   the `release` job of `release.yml` run in it.
   - Required reviewers: the maintainers who may release. Note that `publish` also runs for
     every push to `main`, so each of those waits for approval too.
   - Deployment branches and tags: selected only. Allow the branch `main` and the tags `v*`,
     nothing else.

   The environment protects the workflows as they are on `main`. It does not replace the tag
   ruleset: a changed workflow in a tagged commit could leave the environment out.
4. **Actions** (Settings, Actions, General). Keep the default workflow permissions read-only,
   and require approval for workflows from outside contributors.
5. **The image package** (the package's settings on ghcr.io). Make it public after the first
   push, and give write access to this repository's workflows only.

A strict verifier does not have to trust these settings: the stricter check in the
self-hosting guide pins the commit, and anyone can see whether that commit is on `main`.
