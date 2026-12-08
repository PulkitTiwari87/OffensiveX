import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import "../landing.css";
import { useAuth } from "../auth";
import { Logo } from "../Logo";
import { RadialMap } from "../radial";
import { ErrorBox, useAction, useDocumentTitle } from "../ui";

const BG_CLASSES = [
  { id: "a", label: "Headers", count: 6, strips: [{ value: 3, tone: "medium" as const }, { value: 3, tone: "info" as const }] },
  { id: "b", label: "TLS", count: 4, strips: [{ value: 2, tone: "high" as const }, { value: 2, tone: "low" as const }] },
  { id: "c", label: "CVE", count: 5, strips: [{ value: 5, tone: "critical" as const }] },
  { id: "d", label: "Ports", count: 4, strips: [{ value: 4, tone: "info" as const }] },
];

export function LoginPage() {
  const { login } = useAuth();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const action = useAction();
  useDocumentTitle("Sign in");

  async function submit(event: FormEvent) {
    event.preventDefault();
    await action.run(() => login(username.trim(), password));
    setPassword(""); // never keep the password around once it has been sent
  }

  return (
    <div className="auth">
      <div className="auth-bg" aria-hidden="true">
        <RadialMap classes={BG_CLASSES} ariaLabel="Decorative background" illustrative />
      </div>
      <main className="auth-wrap">
        <Link to="/" className="auth-logo" aria-label="OffensiveX home">
          <Logo size={30} />
        </Link>
        <form onSubmit={submit} className="auth-card" aria-label="Sign in">
          <div>
            <h1>Sign in</h1>
            <p className="auth-muted">Authorized security assessments only.</p>
          </div>
          <div className="auth-fields">
            <label>
              Username
              <input
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                autoComplete="username"
                required
                autoFocus
              />
            </label>
            <label>
              Password
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoComplete="current-password"
                required
              />
            </label>
          </div>
          {action.error && <ErrorBox message={action.error} />}
          <button type="submit" disabled={action.busy}>
            {action.busy ? "Signing in…" : "Sign in"}
          </button>
          <p className="auth-muted auth-small">
            There is no default account. An operator creates the first administrator with{" "}
            <code>offensivex admin create-user</code>.
          </p>
          <Link to="/" className="auth-back">
            Back to home
          </Link>
        </form>
      </main>
    </div>
  );
}
