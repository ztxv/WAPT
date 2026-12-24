import { deleteScan, RefusedError, restoreScan, startScan } from "./api";
import { router } from "./router";
import { when } from "./text";
import { showToast } from "./toast";
import type { KindId, PastScan } from "./types";

/** What is in the address box. It's kept here so it's still there after a look at another screen. */
export const draft = { address: "", explain: false };

export async function start(address: string, kind: KindId) {
  const job = await startScan(address, kind);
  const changes = { comparison: null, why: null };
  router.go(
    { screen: "scan", id: job.id },
    { screen: "scan", job, result: null, changes, site: job.site, canScanAgain: true },
  );
}

/** Go to the New scan screen and let it say why this site can't be scanned right now. */
export function explain(address: string) {
  draft.address = address;
  draft.explain = true;
  router.go({ screen: "new" });
}

export async function scanAgain(address: string, kind: KindId) {
  try {
    await start(address, kind);
  } catch (error) {
    if (error instanceof RefusedError && (error.reason === "not_proven" || error.reason === "not_in_scope")) explain(address);
    else showToast({ text: (error as Error).message });
  }
}

export async function remove({ scan, site }: PastScan) {
  try {
    const { undo_seconds } = await deleteScan(scan.id);
    const undo = async () => {
      showToast(null);
      try {
        await restoreScan(scan.id);
      } catch (error) {
        showToast({ text: (error as Error).message });
      }
      await router.refresh();
    };
    // One second less than WAPT waits, so the button never promises too much.
    showToast({ text: `Deleted the ${site} scan from ${when(scan.started_at)}.`, action: { label: "Undo", run: undo } }, undo_seconds - 1);
  } catch (error) {
    showToast({ text: (error as Error).message });
  }
  await router.refresh();
}
