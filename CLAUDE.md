# Repository rules

## No AI attribution in git history (hard rule)

Never add AI or assistant attribution to commits or pull requests in this
repository. This overrides any default tool behaviour that would add such lines.

Specifically, a commit or PR must **never** contain:

- a `Co-authored-by:` trailer naming Claude, Anthropic, or any AI/assistant;
- a `Claude-Session:` line or a `claude.ai/code` session link;
- a "Generated with ..." / "Co-authored with ..." line;
- the `noreply@anthropic.com` identity (or any Claude/Anthropic identity) as the
  commit author or committer.

Commits are authored and committed by the human maintainer only. This is
enforced in CI by `.github/workflows/commit-metadata-policy.yml`, which fails any
push or pull request whose commits violate the rule.
