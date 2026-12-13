import { useEffect, useState } from "react";
import { resolveTaskApproval } from "../api/web";
import { useT } from "../i18n";
import type { PendingApproval } from "../utils/approvals";

interface ApprovalCardProps {
  taskId: string;
  approval: PendingApproval;
}

export function ApprovalCard({ taskId, approval }: ApprovalCardProps) {
  const { t } = useT();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setBusy(false);
    setError(null);
  }, [taskId, approval.requestHash]);

  async function respond(decision: "approve" | "deny") {
    setBusy(true);
    setError(null);
    try {
      await resolveTaskApproval(taskId, approval.requestHash, decision);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  const meta = [
    String(approval.payload.kind ?? ""),
    String(approval.payload.cwd ?? ""),
    String(approval.payload.detail ?? ""),
  ]
    .filter(Boolean)
    .join(" · ");

  return (
    <div className="approval-card" role="region" aria-label={t("console.approval_title")}>
      <h5>{t("console.approval_title")}</h5>
      <div className="approval-question">
        {String(approval.payload.question ?? "")}
      </div>
      {meta && <div className="approval-meta">{meta}</div>}
      <div className="approval-actions">
        <button
          type="button"
          className="primary-btn"
          disabled={busy}
          onClick={() => void respond("approve")}
        >
          {t("console.approval_approve")}
        </button>
        <button
          type="button"
          className="danger-btn"
          disabled={busy}
          onClick={() => void respond("deny")}
        >
          {t("console.approval_deny")}
        </button>
      </div>
      {error && <div className="approval-error">{error}</div>}
    </div>
  );
}
