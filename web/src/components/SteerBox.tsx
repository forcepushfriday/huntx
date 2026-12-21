import { useState } from "react";
import { api } from "../api";

/** The operator's voice: hints steer running work, goals define success.
 *  Both land in the store through the same dispatch the agents use. Styled
 *  as two prompt lines - type, Enter sends. */
export default function SteerBox({
  project,
  onChanged,
}: {
  project: string;
  onChanged?: () => void;
}) {
  const [hint, setHint] = useState("");
  const [goal, setGoal] = useState("");
  const [error, setError] = useState<string | null>(null);

  const submit = async (kind: "hint" | "goal") => {
    const text = kind === "hint" ? hint : goal;
    if (!text.trim()) return;
    setError(null);
    try {
      if (kind === "hint") {
        await api.hintAdd(project, text.trim(), "operator: from the UI");
        setHint("");
      } else {
        await api.goalAdd(project, text.trim());
        setGoal("");
      }
      onChanged?.();
    } catch (e) {
      setError(String(e));
    }
  };

  return (
    <div className="steer">
      <label className="steer-line">
        <span className="steer-prompt">hint&gt;</span>
        <input
          placeholder="look at the basket endpoint for cross-user access…"
          value={hint}
          onChange={(e) => setHint(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && submit("hint")}
        />
        <kbd className="steer-kbd">⏎</kbd>
      </label>
      <label className="steer-line">
        <span className="steer-prompt steer-goal">goal&gt;</span>
        <input
          placeholder="demonstrate IDOR on order history…"
          value={goal}
          onChange={(e) => setGoal(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && submit("goal")}
        />
        <kbd className="steer-kbd">⏎</kbd>
      </label>
      {error && <div className="rl-err">! {error}</div>}
    </div>
  );
}
