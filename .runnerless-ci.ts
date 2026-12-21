import {
  badge, BadgeSize, BadgeSource, checks, Delivery, jobs, operation, OperationRef,
  packages, policies, pulls, RegistryPublishRequest, release, repo, workflow, WriteResult,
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

// Actions supplies verified upload assets; registry credentials and writes stay
// inside Runnerless. Each independently versioned crate retains its own tag.
function publicationResult(name: string): void {
  const job = jobs.find("publish-" + name);
  if (job.found) checks.report("crates.io / " + name, job.succeeded(), "crates.io publication: " + job.describe());
}

function stageCrate(
  d: Delivery,
  name: string,
  versionFile: string,
  dep1: OperationRef<WriteResult> | null = null,
  dep2: OperationRef<WriteResult> | null = null,
  dep3: OperationRef<WriteResult> | null = null,
  dep4: OperationRef<WriteResult> | null = null,
  dep5: OperationRef<WriteResult> | null = null,
): OperationRef<WriteResult> | null {
  const version = repo.readText(versionFile, "head").trim();
  const tag = name + "-v" + version;
  if (d.workflowPath == ".github/workflows/publish-release.yml" && d.headRef != tag) return null;
  // This also fences CI recovery to the immutable release's exact source SHA.
  if (!packages.releasePublished(tag, version)) return null;
  const op = operation("publish-" + name);
  if (dep1 !== null) op.after(dep1);
  if (dep2 !== null) op.after(dep2);
  if (dep3 !== null) op.after(dep3);
  if (dep4 !== null) op.after(dep4);
  if (dep5 !== null) op.after(dep5);
  return packages.crates(op, new RegistryPublishRequest(tag, version)
    .add(name, name + "-" + version + ".cargo-upload"));
}

function publishCrates(d: Delivery): void {
  if (d.isCompletion()) {
    publicationResult("canopy-proto");
    publicationResult("canopy-db");
    publicationResult("canopy-emu");
    publicationResult("canopy-capture");
    publicationResult("canopy-adapters");
    publicationResult("canopy-cli");
    return;
  }
  if (d.isPullRequest()) return;
  const preparedRelease = d.workflowRunSucceeded(".github/workflows/publish-release.yml");
  // Ordinary current-main CI is not a release-asset completion signal.
  const recovery = d.workflowRunSucceeded(".github/workflows/ci.yml")
    && d.headRef == d.baseRef
    && d.head != d.base;
  if (!preparedRelease && !recovery) return;
  const proto = stageCrate(d, "canopy-proto", "crates/canopy-proto/version.txt");
  const db = stageCrate(d, "canopy-db", "crates/canopy-db/version.txt", proto);
  const emu = stageCrate(d, "canopy-emu", "crates/canopy-emu/version.txt", proto, db);
  const capture = stageCrate(d, "canopy-capture", "crates/canopy-capture/version.txt", proto, db);
  const adapters = stageCrate(d, "canopy-adapters", "crates/canopy-adapters/version.txt", proto, emu);
  stageCrate(d, "canopy-cli", "crates/canopy-cli/version.txt", proto, db, emu, capture, adapters);
}

const program = workflow()
  .titlePolicy()
  .use(badge("badge", BadgeSize.Medium, BadgeSource.SlowestJob))
  .use(release.please())
  .on(
    "pr-gates",
    ["pull_request", "status", "workflow_run", "push", "default_branch_ci", "runnerless_completion"],
    checkMainHealth,
  )
  .on("crate-publishing", ["workflow_run", "runnerless_completion"], publishCrates);

export function configure(): void { program.configure(); }
export function run(): void { program.run(); }
