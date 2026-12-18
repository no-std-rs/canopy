import {
  badge, BadgeSize, BadgeSource, checks, Delivery, policies, pulls, release,
  workflow,
} from "runnerless/v1";

function checkMainHealth(d: Delivery): void {
  if (!d.isOpenPullRequest()) return;
  if (d.isPullRequest() && pulls.get().state == "open") {
    policies.validate();
  }
  const health = policies.defaultBranchCi("ci.yml");
  if (!health.ok) {
    checks.report(
      "Main health",
      false,
      "Cannot verify latest main CI: Runnerless must support policies.defaultBranchCi.",
    );
  } else {
    const result = health.require();
    checks.report("Main health", result.passed, result.summary);
  }
}

const program = workflow()
  .titlePolicy()
  .use(badge("badge", BadgeSize.Medium, BadgeSource.SlowestJob))
  .use(release.please())
  .on(
    "pr-gates",
    ["pull_request", "status", "workflow_run", "push", "default_branch_ci", "runnerless_completion"],
    checkMainHealth,
  );

export function configure(): void { program.configure(); }
export function run(): void { program.run(); }
