import { useState } from "react";
import type { AuthProviders, Language } from "../types";

interface LoginScreenProps {
  providers: AuthProviders;
  language: Language;
  busy: boolean;
  error: string | null;
  onLogin: (username: string, password: string) => void;
}

export function LoginScreen({
  providers,
  language,
  busy,
  error,
  onLogin,
}: LoginScreenProps) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);

  const isZh = language === "zh-TW";
  const isJa = language === "ja";

  const title = isZh
    ? "SentinelOps 企業資安戰情台登入"
    : isJa
      ? "SentinelOps エンタープライズログイン"
      : "Sign in to SentinelOps Console";
  const subtitle = isZh
    ? "正式環境已停用示範身分切換；請以授權員工帳號或企業 SSO 登入。"
    : isJa
      ? "本番環境ではデモ切替が無効化されています。社員アカウントまたは企業SSOでログインしてください。"
      : "Production mode enforces verified operator credentials or enterprise OIDC SSO.";

  return (
    <div className="login-shell">
      <main className="login-card" aria-labelledby="login-heading">
        <div className="brand-group">
          <div>
            <p className="brand-kicker">SentinelOps</p>
            <h1 id="login-heading" className="brand-title">
              {title}
            </h1>
            <p className="brand-sub">{subtitle}</p>
          </div>
        </div>

        {error ? (
          <div role="alert" className="status-banner banner-danger small">
            {error}
          </div>
        ) : null}

        <form
          className="login-form"
          onSubmit={(e) => {
            e.preventDefault();
            onLogin(username.trim(), password);
          }}
        >
          <div className="login-field">
            <label htmlFor="username" className="field-label">
              {isZh ? "員工帳號 (Username)" : isJa ? "ユーザー名" : "Username"}
            </label>
            <input
              id="username"
              name="username"
              type="text"
              autoComplete="username"
              spellCheck={false}
              autoCapitalize="none"
              enterKeyHint="next"
              required
              minLength={3}
              maxLength={64}
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className="login-input"
              placeholder="alice"
            />
          </div>

          <div className="login-field">
            <div className="login-label-row">
              <label htmlFor="current-password" className="field-label">
                {isZh ? "密碼 (Password)" : isJa ? "パスワード" : "Password"}
              </label>
              <button
                type="button"
                className="btn-link tiny"
                onClick={() => setShowPassword((prev) => !prev)}
                aria-pressed={showPassword}
              >
                {showPassword
                  ? isZh
                    ? "隱藏密碼"
                    : "Hide password"
                  : isZh
                    ? "顯示密碼"
                    : "Show password"}
              </button>
            </div>
            <input
              id="current-password"
              name="password"
              type={showPassword ? "text" : "password"}
              autoComplete="current-password"
              enterKeyHint="done"
              required
              minLength={8}
              maxLength={128}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="login-input"
            />
          </div>

          <button type="submit" className="btn-primary full-width" disabled={busy}>
            {busy
              ? isZh
                ? "驗證中…"
                : "Signing in…"
              : isZh
                ? "登入戰情台"
                : isJa
                  ? "サインイン"
                  : "Sign In"}
          </button>
        </form>

        {providers.oidc_enabled ? (
          <div className="login-oidc">
            <a href="/api/v1/auth/oidc/login" className="btn-ghost full-width login-oidc-link">
              {isZh
                ? "使用企業 SSO（OIDC / AD）登入"
                : isJa
                  ? "企業 SSO（OIDC）でサインイン"
                  : "Sign in with Enterprise SSO (OIDC)"}
            </a>
          </div>
        ) : null}
      </main>
    </div>
  );
}
