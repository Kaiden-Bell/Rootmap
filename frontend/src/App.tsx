import {
  useEffect,
  useRef,
  useState,
  type FormEvent,
  type ReactNode,
  type SVGProps,
} from "react";
import "./App.css";

//host row returned by the API
type Host = {
  id: number;
  hostname: string | null;
  ip: string;
  operating_system: string | null;
  os_release: string | null;
  subnet_mask: number | null;
  is_active: boolean;
  ssh_username: string | null;
  ssh_port: number;
  has_token: boolean;
  connection_status?: "online" | "offline" | "unknown";
};

type SshKey = {
  public_key: string;
  path: string;
};

type HostKeyInfo = {
  status: "trusted" | "unknown" | "changed";
  fingerprint: string;
  key_type: string;
};

// A dependency of a service. The target may be on another host; an unresolved target has no
// target_service_id and keeps the name it was written as (target_as_written).
type ServiceDependency = {
  dependency_id: number;
  target_service_id: number | null;
  target_service: string | null;
  target_host_id: number | null;
  target_host: string | null;
  target_is_discovered: boolean;
  target_as_written: string | null;
  target_port: number | null;
  kind: string | null;
  protocol: string | null;
  observed: boolean;
  configured: boolean;
  last_seen_at: string;
};

type Service = {
  service_id: number;
  service_name: string;
  service_type: string;
  service_port: number | null;
  bind_address: string | null;
  process_name: string | null;
  host_id: number;
  host: string;
  last_seen_at: string;
  dependencies: ServiceDependency[];
};

type CollectResult = {
  scan_id: number | null;
  message: string;
};

type HostAction = "status" | "token" | "collect" | "remove";

//result of checking a users login
type LoginResponse = {
  username: string;
  must_change_password: boolean;
  access_token: string;
};

type User = {
  id: number;
  username: string;
};

// Screens shown during sign-in and dashboard use
type Screen = "login" | "change-password" | "dashboard";

//dashboard section selected in the sidebar
type Page =
  | "dashboard"
  | "hosts"
  | "collections"
  | "dependency-graph"
  | "settings";

const pageLabels: Record<Page, string> = {
  dashboard: "Dashboard",
  hosts: "Hosts",
  collections: "Collections",
  "dependency-graph": "Dependency Graph",
  settings: "Settings",
};

async function apiRequest<T>(
  path: string,
  options: { method?: string; body?: object; accessToken?: string } = {},
): Promise<T> {
  let response: Response;

  try {
    const headers: Record<string, string> = { "Content-Type": "application/json" };
    if (options.accessToken) {
      headers.Authorization = `Bearer ${options.accessToken}`;
    }
    response = await fetch(`/api${path}`, {
      method: options.method ?? "GET",
      headers,
      ...(options.body ? { body: JSON.stringify(options.body) } : {}),
    });
  } catch (error) {
    if (error instanceof TypeError) {
      throw new ApiRequestError(
        "Unable to reach the RootMap API. Check the backend connection.",
        0,
      );
    }

    throw error;
  }

  if (!response.ok) {
    let message = `Request failed (${response.status}).`;

    try {
      const error: unknown = await response.json();
      if (
        typeof error === "object" &&
        error !== null &&
        "detail" in error &&
        typeof error.detail === "string"
      ) {
        message = error.detail;
      }
    } catch (error) {
      if (!(error instanceof SyntaxError)) throw error;
    }

    throw new ApiRequestError(message, response.status);
  }

  try {
    return (await response.json()) as T;
  } catch (error) {
    if (error instanceof SyntaxError) {
      throw new ApiRequestError(
        "The RootMap API returned an invalid response.",
        response.status,
      );
    }

    throw error;
  }
}

class ApiRequestError extends Error {
  readonly status: number;

  constructor(
    message: string,
    status: number,
  ) {
    super(message);
    this.name = "ApiRequestError";
    this.status = status;
  }
}

function requestErrorMessage(error: unknown, fallback: string): string {
  return error instanceof ApiRequestError ? error.message : fallback;
}

function csvCell(value: string | number | boolean | null): string {
  const text = String(value ?? "");
  const safeText = /^[=+\-@\t\r]/.test(text) ? `'${text}` : text;
  return `"${safeText.replaceAll('"', '""')}"`;
}

function downloadHostsCsv(hosts: Host[]) {
  const columns: Array<{ label: string; value: (host: Host) => string | number | boolean | null }> = [
    { label: "ID", value: (host) => host.id },
    { label: "Hostname", value: (host) => host.hostname },
    {
      label: "IP/Subnet",
      value: (host) => `${host.ip}/${host.subnet_mask ?? "—"}`,
    },
    {
      label: "Operating system",
      value: (host) => `${host.operating_system ?? ""} ${host.os_release ?? ""}`.trim(),
    },
    { label: "Status", value: (host) => host.is_active ? "Active" : "Inactive" },
    { label: "SSH username", value: (host) => host.ssh_username },
    {
      label: "Reachable",
      value: (host) => host.connection_status === "online" ? "Yes" : "No",
    },
    { label: "SSH port", value: (host) => host.ssh_port },
  ];
  const rows = [
    columns.map((column) => csvCell(column.label)).join(","),
    ...hosts.map((host) =>
      columns.map((column) => csvCell(column.value(host))).join(","),
    ),
  ];
  const file = new Blob([`\uFEFF${rows.join("\r\n")}`], {
    type: "text/csv;charset=utf-8",
  });
  const url = URL.createObjectURL(file);
  const link = document.createElement("a");
  link.href = url;
  link.download = "rootmap-hosts.csv";
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 0);
}

//Render login and host dashboard
function App() {
  const [screen, setScreen] = useState<Screen>("login");
  const [activePage, setActivePage] = useState<Page>("dashboard");
  const [username, setUsername] = useState("");
  const [accessToken, setAccessToken] = useState("");
  const [isDarkMode, setIsDarkMode] = useState(
    () => window.localStorage.getItem("rootmap-theme") === "dark",
  );
  const [currentPassword, setCurrentPassword] = useState("");
  const [hosts, setHosts] = useState<Host[]>([]);
  const [isAddingHost, setIsAddingHost] = useState(false);
  const [editingHost, setEditingHost] = useState<Host | null>(null);
  const [installingHost, setInstallingHost] = useState<Host | null>(null);
  const [hostError, setHostError] = useState<string | null>(null);
  const [isLoadingHosts, setIsLoadingHosts] = useState(false);
  const [pendingHostId, setPendingHostId] = useState<number | null>(null);
  const [pendingAction, setPendingAction] = useState<HostAction | null>(null);
  const [hostNotice, setHostNotice] = useState<string | null>(null);
  const [loginError, setLoginError] = useState<string | null>(null);
  const [passwordError, setPasswordError] = useState<string | null>(null);
  const [logoutError, setLogoutError] = useState<string | null>(null);
  const [isSigningOut, setIsSigningOut] = useState(false);
  const hostsRequestGeneration = useRef(0);

  useEffect(() => {
    document.documentElement.dataset.theme = isDarkMode ? "dark" : "light";
    window.localStorage.setItem("rootmap-theme", isDarkMode ? "dark" : "light");
  }, [isDarkMode]);

  // Load saved hosts when dashboard opens
  useEffect(() => {
    if (screen !== "dashboard") return;
    let isCurrent = true;
    const requestGeneration = hostsRequestGeneration;

    async function loadHosts() {
      const generation = ++requestGeneration.current;
      setHostError(null);

      try {
        const loadedHosts = await apiRequest<Host[]>("/hosts");
        if (isCurrent && generation === requestGeneration.current) setHosts(loadedHosts);
      } catch (error) {
        if (isCurrent && generation === requestGeneration.current) {
          setHostError(
            requestErrorMessage(error, "Unable to load hosts. Check the API connection."),
          );
        }
      } finally {
        if (isCurrent && generation === requestGeneration.current) setIsLoadingHosts(false);
      }
    }

    void loadHosts();
    return () => {
      isCurrent = false;
      requestGeneration.current++;
    };
  }, [screen]);

  async function handleRefreshHosts() {
    const generation = ++hostsRequestGeneration.current;
    setIsLoadingHosts(true);
    setHostError(null);

    try {
      const loadedHosts = await apiRequest<Host[]>("/hosts");
      if (generation === hostsRequestGeneration.current) setHosts(loadedHosts);
    } catch (error) {
      if (generation === hostsRequestGeneration.current) {
        setHostError(
          requestErrorMessage(error, "Unable to refresh hosts. Check the API connection."),
        );
      }
    } finally {
      if (generation === hostsRequestGeneration.current) setIsLoadingHosts(false);
    }
  }

  async function handleSignOut() {
    setLogoutError(null);
    setIsSigningOut(true);
    try {
      await apiRequest("/logout", { method: "POST", accessToken });
    } catch (error) {
      if (!(error instanceof ApiRequestError && error.status === 401)) {
        setLogoutError(requestErrorMessage(error, "Unable to sign out. Please try again."));
        setIsSigningOut(false);
        return;
      }
    }
    hostsRequestGeneration.current++;
    setScreen("login");
    setAccessToken("");
    setUsername("");
    setHosts([]);
    setInstallingHost(null);
    setIsAddingHost(false);
    setEditingHost(null);
    setIsSigningOut(false);
  }

  // Check the login and show next screen
  async function handleLogin(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setLoginError(null);

    const form = new FormData(event.currentTarget);
    const loginUsername = String(form.get("username") ?? "");
    const password = String(form.get("password") ?? "");

    try {
      const result = await apiRequest<LoginResponse>("/login", {
        method: "POST",
        body: { username: loginUsername, password },
      });

      setUsername(result.username);
      setAccessToken(result.access_token);
      setActivePage("dashboard");

      if (result.must_change_password) {
        setCurrentPassword(password);
        setScreen("change-password");
      } else {
        setIsLoadingHosts(true);
        setScreen("dashboard");
      }
    } catch (error) {
      setLoginError(
        error instanceof ApiRequestError && error.status === 401
          ? "Incorrect username or password."
          : requestErrorMessage(
              error,
              "Unable to sign in. Check the API connection and try again.",
            ),
      );
    }
  }

  //Save users new password
  async function handlePasswordChange(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setPasswordError(null);

    const form = new FormData(event.currentTarget);
    const newPassword = String(form.get("new-password") ?? "");
    const confirmedPassword = String(form.get("confirm-password") ?? "");

    if (newPassword !== confirmedPassword) {
      setPasswordError("Passwords do not match.");
      return;
    }

    try {
      await apiRequest("/change-password", {
        method: "POST",
        body: {
          username,
          current_password: currentPassword,
          new_password: newPassword,
        },
      });

      setCurrentPassword("");
      setIsLoadingHosts(true);
      setScreen("dashboard");
    } catch (error) {
      setPasswordError(
        requestErrorMessage(
          error,
          "Unable to change your password. Check the API connection and try again.",
        ),
      );
    }
  }

  // Save host details and update the table
  async function handleSaveHost(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setHostError(null);

    const formElement = event.currentTarget;
    const form = new FormData(formElement);
    const body = {
      ssh_username: String(form.get("ssh_username") ?? "").trim(),
      ip: String(form.get("ip") ?? "").trim(),
    };

    try {
      const savedHost = editingHost
        ? await apiRequest<Host>(`/hosts/${editingHost.id}`, {
            method: "PUT",
            body,
          })
        : await apiRequest<Host>("/hosts", { method: "POST", body });

      hostsRequestGeneration.current++;
      setIsLoadingHosts(false);
      setHosts((currentHosts) =>
        editingHost
          ? currentHosts.map((host) => host.id === savedHost.id ? savedHost : host)
          : [savedHost, ...currentHosts],
      );
      setIsAddingHost(false);
      setEditingHost(null);
      formElement.reset();
    } catch (error) {
      setHostError(
        requestErrorMessage(
          error,
          "Unable to save host. Check the details and API connection.",
        ),
      );
    }
  }

  async function handleRemoveHost(host: Host) {
    if (
      !window.confirm(
        `Are you sure you want to delete ${host.hostname}?\n\n` +
          "All stored data pertaining to this host will be permanently deleted, " +
          "including its scans, services, dependencies, evidence, and host tokens. " +
          "This action cannot be undone.",
      )
    ) {
      return;
    }

    setHostError(null);
    setHostNotice(null);
    setPendingHostId(host.id);
    setPendingAction("remove");

    try {
      await apiRequest(`/hosts/${host.id}`, { method: "DELETE", accessToken });
      hostsRequestGeneration.current++;
      setIsLoadingHosts(false);
      setHosts((currentHosts) => currentHosts.filter((currentHost) => currentHost.id !== host.id));
    } catch (error) {
      setHostError(
        requestErrorMessage(
          error,
          "Unable to remove host. Check the API connection.",
        ),
      );
    } finally {
      setPendingHostId(null);
      setPendingAction(null);
    }
  }

  async function handleHostStatusChange(host: Host, isActive: boolean) {
    if (
      host.is_active &&
      !window.confirm(
        `Deactivate ${host.hostname}? Its related data will be preserved, but its access token is revoked. Click Rotate token after reactivating.`,
      )
    ) {
      return;
    }

    setHostError(null);
    setHostNotice(null);
    setPendingHostId(host.id);
    setPendingAction("status");

    try {
      const updatedHost = await apiRequest<Host>(`/hosts/${host.id}/status`, {
        method: "PATCH",
        body: { is_active: isActive },
      });
      setHosts((currentHosts) =>
        currentHosts.map((currentHost) =>
          currentHost.id === updatedHost.id
            ? {
                ...currentHost,
                ...updatedHost,
                connection_status:
                  updatedHost.connection_status ?? currentHost.connection_status,
              }
            : currentHost,
        ),
      );
    } catch (error) {
      setHostError(
        requestErrorMessage(
          error,
          `Unable to ${isActive ? "reactivate" : "deactivate"} host. Check the API connection.`,
        ),
      );
    } finally {
      setPendingHostId(null);
      setPendingAction(null);
    }
  }

  // Install (or replace) the host's token over SSH
  async function handleProvisionToken(host: Host) {
    setHostError(null);
    setHostNotice(null);
    setPendingHostId(host.id);
    setPendingAction("token");

    try {
      const updatedHost = await apiRequest<Host>(`/hosts/${host.id}/token`, {
        method: "POST",
      });
      setHosts((currentHosts) =>
        currentHosts.map((currentHost) =>
          currentHost.id === updatedHost.id
            ? {
                ...currentHost,
                ...updatedHost,
                connection_status:
                  updatedHost.connection_status ?? currentHost.connection_status,
              }
            : currentHost,
        ),
      );
      const hostLabel = host.hostname ?? host.ip;

      setHostNotice(
        `Token ${host.has_token ? "rotated" : "installed"} on ${hostLabel}`,
      );
    } catch (error) {
      setHostError(
        requestErrorMessage(
          error,
          `Unable to provision a token for ${host.hostname}. Check the API connection.`,
        ),
      );
    } finally {
      setPendingHostId(null);
      setPendingAction(null);
    }
  }

  // Run the collector on the host now
  async function handleCollect(host: Host) {
    setHostError(null);
    setHostNotice(null);
    setPendingHostId(host.id);
    setPendingAction("collect");

    try {
      const result = await apiRequest<CollectResult>(`/hosts/${host.id}/collect`, {
        method: "POST",
      });
      const hostLabel = host.hostname ?? host.ip;
      setHostNotice(
        result.scan_id === null
          ? `Collected ${hostLabel}.`
          : `Collected ${hostLabel} (scan ${result.scan_id}).`,
      );
    } catch (error) {
      const hostLabel = host.hostname ?? host.ip;
      setHostError(
        requestErrorMessage(
          error,
          `Unable to collect from ${hostLabel}. Check the API connection.`,
        ),
      );
    } finally {
      setPendingHostId(null);
      setPendingAction(null);
    }
  }

  if (screen === "login") {
    return (
      <AuthLayout key="login">
        <section className="panel auth-panel">
          <h1>Sign in</h1>
          <form onSubmit={handleLogin}>
            {loginError && <p className="form-message error" role="alert">{loginError}</p>}
            <label>
              Username
              <input name="username" autoComplete="username" required />
            </label>
            <label>
              Password
              <input
                name="password"
                type="password"
                autoComplete="current-password"
                required
              />
            </label>
            <button className="primary-button auth-submit" type="submit">Sign in</button>
          </form>
        </section>
      </AuthLayout>
    );
  }

  if (screen === "change-password") {
    return (
      <AuthLayout key="change-password">
        <section className="panel auth-panel">
          <h1>Update password</h1>
          <form onSubmit={handlePasswordChange}>
            {passwordError && <p className="form-message error" role="alert">{passwordError}</p>}
            <label>
              New password
              <input
                name="new-password"
                type="password"
                autoComplete="new-password"
                minLength={8}
                required
              />
            </label>
            <p className="field-note">Minimum 8 characters.</p>
            <label>
              Confirm new password
              <input
                name="confirm-password"
                type="password"
                autoComplete="new-password"
                minLength={8}
                required
              />
            </label>
            <button className="primary-button auth-submit" type="submit">Update password</button>
          </form>
        </section>
      </AuthLayout>
    );
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <Brand />
        <nav className="main-navigation" aria-label="Main navigation">
          {(Object.keys(pageLabels) as Page[]).map((page) => (
            <button
              key={page}
              className={`nav-item${activePage === page ? " selected" : ""}`}
              aria-current={activePage === page ? "page" : undefined}
              onClick={() => {
                setActivePage(page);
                setIsAddingHost(false);
                setEditingHost(null);
                setHostError(null);
                setHostNotice(null);
              }}
            >
              {pageLabels[page]}
            </button>
          ))}
        </nav>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div className="account-menu">
            {/* <span className="account-avatar" aria-hidden="true">
              {username.charAt(0).toUpperCase()}
            </span> */}
            <span>{username}</span>
            <button
              className="sign-out-button"
              disabled={isSigningOut}
              onClick={() => void handleSignOut()}
            >
              Sign out
            </button>
            {logoutError && <p className="form-message error" role="alert">{logoutError}</p>}
          </div>
        </header>

        <main className="content">
          {activePage === "dashboard" && (
            <Dashboard
              accessToken={accessToken}
              hosts={hosts}
              hostError={hostError}
              isLoadingHosts={isLoadingHosts}
              onOpenHosts={() => setActivePage("hosts")}
            />
          )}
          {activePage === "hosts" && (
            <HostsPage
              accessToken={accessToken}
              hosts={hosts}
              hostError={hostError}
              hostNotice={hostNotice}
              onDismissNotice={() => setHostNotice(null)}
              isLoadingHosts={isLoadingHosts}
              pendingHostId={pendingHostId}
              pendingAction={pendingAction}
              isAddingHost={isAddingHost}
              editingHost={editingHost}
              onSaveHost={handleSaveHost}
              onCancelAdd={() => {
                setIsAddingHost(false);
                setEditingHost(null);
                setHostError(null);
              }}
              onRefresh={handleRefreshHosts}
              onEditHost={(host) => {
                setEditingHost(host);
                setIsAddingHost(false);
                setHostError(null);
                setHostNotice(null);
              }}
              onRemoveHost={handleRemoveHost}
              onHostStatusChange={handleHostStatusChange}
              onProvisionToken={handleProvisionToken}
              onCollect={handleCollect}
              onInstallHost={setInstallingHost}
              onStartAdd={() => {
                setIsAddingHost(true);
                setEditingHost(null);
                setHostError(null);
                setHostNotice(null);
              }}
            />
          )}
          {activePage === "collections" && (
            <OutlinePage
              layout="collections"
              title="Collections"
            />
          )}
          {activePage === "dependency-graph" && (
            <OutlinePage
              layout="dependency-graph"
              title="Dependency Graph"
            />
          )}
          {activePage === "settings" && (
            <SettingsPage
              username={username}
              accessToken={accessToken}
              isDarkMode={isDarkMode}
              onToggleDarkMode={() => setIsDarkMode((current) => !current)}
              onUsernameChanged={setUsername}
            />
          )}
          {installingHost && (
            <InstallInstructionsDialog
              host={installingHost}
              accessToken={accessToken}
              onClose={() => setInstallingHost(null)}
            />
          )}
        </main>
      </div>
    </div>
  );
}

function SettingsPage({
  username,
  accessToken,
  isDarkMode,
  onToggleDarkMode,
  onUsernameChanged,
}: {
  username: string;
  accessToken: string;
  isDarkMode: boolean;
  onToggleDarkMode: () => void;
  onUsernameChanged: (username: string) => void;
}) {
  const [activeSection, setActiveSection] = useState<"account" | "users">("account");

  return (
    <>
      <div className="page-heading">
        <div>
          <h1>Settings</h1>
        </div>
      </div>
      <nav className="settings-navigation" aria-label="Settings pages">
        <button
          type="button"
          aria-current={activeSection === "account" ? "page" : undefined}
          onClick={() => setActiveSection("account")}
        >
          Account
        </button>
        <button
          type="button"
          aria-current={activeSection === "users" ? "page" : undefined}
          onClick={() => setActiveSection("users")}
        >
          User management
        </button>
      </nav>
      {activeSection === "account" ? (
        <AccountSettingsPage
          username={username}
          accessToken={accessToken}
          isDarkMode={isDarkMode}
          onToggleDarkMode={onToggleDarkMode}
          onUsernameChanged={onUsernameChanged}
        />
      ) : (
        <UserManagementPage username={username} accessToken={accessToken} />
      )}
    </>
  );
}

function AccountSettingsPage({
  username,
  accessToken,
  isDarkMode,
  onToggleDarkMode,
  onUsernameChanged,
}: {
  username: string;
  accessToken: string;
  isDarkMode: boolean;
  onToggleDarkMode: () => void;
  onUsernameChanged: (username: string) => void;
}) {
  const [newUsername, setNewUsername] = useState(username);
  const [usernameError, setUsernameError] = useState<string | null>(null);
  const [usernameMessage, setUsernameMessage] = useState<string | null>(null);
  const [isSavingUsername, setIsSavingUsername] = useState(false);
  const [passwordError, setPasswordError] = useState<string | null>(null);
  const [passwordMessage, setPasswordMessage] = useState<string | null>(null);
  const [isSavingPassword, setIsSavingPassword] = useState(false);

  async function handleUsernameChange(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setUsernameError(null);
    setUsernameMessage(null);

    const trimmedUsername = newUsername.trim();
    if (!trimmedUsername) {
      setUsernameError("Username cannot be blank.");
      return;
    }
    if (trimmedUsername === username) {
      setUsernameMessage("Your username is unchanged.");
      return;
    }
    if (
      !window.confirm(
        `Change your username from "${username}" to "${trimmedUsername}"?`,
      )
    ) {
      return;
    }

    setIsSavingUsername(true);

    try {
      const updatedUser = await apiRequest<User>("/users/me", {
        method: "PATCH",
        body: { username: trimmedUsername },
        accessToken,
      });
      setNewUsername(updatedUser.username);
      onUsernameChanged(updatedUser.username);
      setUsernameMessage("Your username was updated.");
    } catch (requestError) {
      setUsernameError(requestErrorMessage(requestError, "Unable to update your username."));
    } finally {
      setIsSavingUsername(false);
    }
  }

  async function handleAccountPasswordChange(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setPasswordError(null);
    setPasswordMessage(null);

    const formElement = event.currentTarget;
    const form = new FormData(formElement);
    const currentPassword = String(form.get("current-password") ?? "");
    const newPassword = String(form.get("new-password") ?? "");
    const confirmedPassword = String(form.get("confirm-password") ?? "");

    if (newPassword !== confirmedPassword) {
      setPasswordError("Passwords do not match.");
      return;
    }

    setIsSavingPassword(true);
    try {
      await apiRequest("/change-password", {
        method: "POST",
        body: {
          username,
          current_password: currentPassword,
          new_password: newPassword,
        },
      });
      formElement.reset();
      setPasswordMessage("Your password was updated.");
    } catch (requestError) {
      setPasswordError(
        requestErrorMessage(requestError, "Unable to change your password."),
      );
    } finally {
      setIsSavingPassword(false);
    }
  }

  return (
    <>
      {usernameError && <p className="form-message error" role="alert">{usernameError}</p>}
      {usernameMessage && <p className="form-message success" role="status">{usernameMessage}</p>}
      <section className="panel settings-section account-settings">
        <h2>Account</h2>
        <form className="settings-inline-form" onSubmit={handleUsernameChange}>
          <label>
            Edit username
            <input
              name="username"
              autoComplete="username"
              maxLength={64}
              required
              value={newUsername}
              onChange={(event) => setNewUsername(event.currentTarget.value)}
            />
          </label>
          <button className="primary-button" type="submit" disabled={isSavingUsername}>
            {isSavingUsername ? "Saving…" : "Save username"}
          </button>
        </form>
      </section>

      {passwordError && <p className="form-message error" role="alert">{passwordError}</p>}
      {passwordMessage && <p className="form-message success" role="status">{passwordMessage}</p>}
      <section className="panel settings-section password-settings">
        <h2>Change password</h2>
        <form className="settings-password-form" onSubmit={handleAccountPasswordChange}>
          <label>
            Current password
            <input
              name="current-password"
              type="password"
              autoComplete="current-password"
              required
            />
          </label>
          <label>
            New password
            <input
              name="new-password"
              type="password"
              autoComplete="new-password"
              minLength={8}
              required
            />
          </label>
          <label>
            Confirm new password
            <input
              name="confirm-password"
              type="password"
              autoComplete="new-password"
              minLength={8}
              required
            />
          </label>
          <button className="primary-button" type="submit" disabled={isSavingPassword}>
            {isSavingPassword ? "Updating…" : "Update password"}
          </button>
        </form>
      </section>

      <section className="panel settings-section appearance-settings">
        <div className="appearance-intro">
          <span
            className={`appearance-icon${isDarkMode ? " is-dark" : ""}`}
            aria-hidden="true"
          >
            {isDarkMode ? "☾" : "☀"}
          </span>
          <div>
            <h2>Appearance</h2>
          </div>
        </div>
        <div className="appearance-option">
          <span className={!isDarkMode ? "theme-choice-active" : undefined}>Light</span>
          <button
            className="theme-toggle"
            type="button"
            role="switch"
            aria-label="Dark mode"
            aria-checked={isDarkMode}
            onClick={onToggleDarkMode}
          >
            <span className="theme-toggle-thumb" />
          </button>
          <span className={isDarkMode ? "theme-choice-active" : undefined}>Dark</span>
        </div>
      </section>
    </>
  );
}

function UserManagementPage({
  username,
  accessToken,
}: {
  username: string;
  accessToken: string;
}) {
  const [users, setUsers] = useState<User[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [isSaving, setIsSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  useEffect(() => {
    let isCurrent = true;

    async function loadUsers() {
      setIsLoading(true);
      setError(null);
      try {
        const loadedUsers = await apiRequest<User[]>("/users", { accessToken });
        if (isCurrent) setUsers(loadedUsers);
      } catch (requestError) {
        if (isCurrent) {
          setError(requestErrorMessage(requestError, "Unable to load users."));
        }
      } finally {
        if (isCurrent) setIsLoading(false);
      }
    }

    void loadUsers();
    return () => {
      isCurrent = false;
    };
  }, [accessToken]);

  async function handleAddUser(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    setMessage(null);
    setIsSaving(true);
    const form = event.currentTarget;
    const formData = new FormData(form);
    const newUsername = String(formData.get("username") ?? "").trim();

    try {
      const newUser = await apiRequest<User>("/users", {
        method: "POST",
        body: { username: newUsername },
        accessToken,
      });
      setUsers((currentUsers) => [...currentUsers, newUser].sort((a, b) =>
        a.username.localeCompare(b.username),
      ));
      form.reset();
      setMessage(`${newUser.username} was added.`);
    } catch (requestError) {
      setError(requestErrorMessage(requestError, "Unable to add user."));
    } finally {
      setIsSaving(false);
    }
  }

  async function handleRemoveUser(user: User) {
    if (user.username === username) return;
    if (!window.confirm(`Remove ${user.username}? They will no longer be able to sign in.`)) {
      return;
    }
    setError(null);
    setMessage(null);

    try {
      await apiRequest(`/users/${user.id}`, { method: "DELETE", accessToken });
      setUsers((currentUsers) => currentUsers.filter((item) => item.id !== user.id));
      setMessage(`${user.username} was removed.`);
    } catch (requestError) {
      setError(requestErrorMessage(requestError, "Unable to remove user."));
    }
  }

  return (
    <div>
      {error && <p className="form-message error" role="alert">{error}</p>}
      {message && <p className="form-message success" role="status">{message}</p>}
      <section className="panel settings-section user-management-panel">
        <h2>User management</h2>
        <div className="settings-subsection">
          <h3>Add user</h3>
          <form className="user-form" onSubmit={handleAddUser}>
            <label htmlFor="new-user-username">Username</label>
            <div className="user-entry-row">
              <input
                id="new-user-username"
                name="username"
                autoComplete="off"
                maxLength={64}
                required
              />
              <button className="primary-button" type="submit" disabled={isSaving}>
                {isSaving ? "Adding…" : "Add user"}
              </button>
            </div>
            <div className="user-entry-note">
              <span className="field-note">(Temporary password: Password)</span>
            </div>
          </form>
        </div>

        <div className="settings-subsection user-list-panel">
          <h3>Users</h3>
          {isLoading ? (
            <p className="empty-state">Loading users…</p>
          ) : users.length === 0 ? (
            <p className="empty-state">No users are available.</p>
          ) : (
            <div className="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>Username</th>
                    <th>Role</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {users.map((user) => (
                    <tr key={user.id}>
                      <td>{user.username}{user.username === username ? " (you)" : ""}</td>
                      <td>Administrator</td>
                      <td>
                        <button
                          className="row-action is-danger"
                          type="button"
                          aria-label={`Remove user ${user.username}`}
                          disabled={user.username === username || users.length === 1}
                          onClick={() => void handleRemoveUser(user)}
                        >
                          Remove
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </section>
    </div>
  );
}

function AuthLayout({ children }: { children: ReactNode }) {
  return (
    <main className="auth-page">
      <aside className="auth-brand-panel">
        <div className="auth-brand">
          <strong>RootMap</strong>
          <NetworkMark className="auth-brand-logo" aria-hidden="true" />
        </div>
      </aside>
      <section className="auth-main">
        {children}
      </section>
    </main>
  );
}

function Brand() {
  return (
    <div className="brand">
      <span className="brand-mark" aria-hidden="true">
        <NetworkMark className="brand-mark-art" />
      </span>
      <strong>RootMap</strong>
    </div>
  );
}

function NetworkMark(props: SVGProps<SVGSVGElement>) {
  return (
    <svg viewBox="0 0 360 220" fill="none" {...props}>
      <path d="M55 45L180 110L305 45M55 175L180 110L305 175M55 45L55 175M305 45L305 175" />
      <rect x="34" y="24" width="42" height="42" rx="4" />
      <rect x="159" y="89" width="42" height="42" rx="4" />
      <rect x="284" y="24" width="42" height="42" rx="4" />
      <rect x="34" y="154" width="42" height="42" rx="4" />
      <rect x="284" y="154" width="42" height="42" rx="4" />
    </svg>
  );
}

function Dashboard({
  accessToken,
  hosts,
  hostError,
  isLoadingHosts,
  onOpenHosts,
}: {
  accessToken: string;
  hosts: Host[];
  hostError: string | null;
  isLoadingHosts: boolean;
  onOpenHosts: () => void;
}) {
  const [services, setServices] = useState<Service[] | null>(null);
  const [isLoadingServices, setIsLoadingServices] = useState(true);
  const [servicesError, setServicesError] = useState<string | null>(null);
  const onlineHosts = hosts.filter((host) => host.connection_status === "online").length;
  const offlineHosts = hosts.filter((host) => host.connection_status === "offline").length;
  const uncheckedHosts = hosts.length - onlineHosts - offlineHosts;

  useEffect(() => {
    if (isLoadingHosts) return;
    let isCurrent = true;

    async function loadServices() {
      setIsLoadingServices(true);
      setServicesError(null);
      try {
        const loadedServices = await apiRequest<Service[]>("/services", { accessToken });
        if (isCurrent) setServices(loadedServices);
      } catch (error) {
        if (isCurrent) {
          setServicesError(
            requestErrorMessage(error, "Unable to load services. Check the API connection."),
          );
        }
      } finally {
        if (isCurrent) setIsLoadingServices(false);
      }
    }

    void loadServices();
    return () => {
      isCurrent = false;
    };
  }, [accessToken, isLoadingHosts]);

  const dependencyCount = services?.reduce(
    (total, service) => total + service.dependencies.length,
    0,
  );
  const lastCollection = services?.reduce<string | null>((latest, service) => {
    if (!latest || Date.parse(service.last_seen_at) > Date.parse(latest)) {
      return service.last_seen_at;
    }
    return latest;
  }, null) ?? null;

  return (
    <>
      <div className="page-heading">
        <div>
          <h1>Dashboard</h1>
        </div>
      </div>

      {hostError && <p className="form-message error" role="alert">{hostError}</p>}
      {servicesError && <p className="form-message error" role="alert">{servicesError}</p>}
      <section className="summary-grid" aria-label="Host summary">
        <article className="panel summary-card">
          <span className="summary-label">Online hosts</span>
          <strong>{isLoadingHosts ? "—" : onlineHosts}</strong>
          <span className="muted">
            {isLoadingHosts
              ? "Checking SSH connectivity"
              : `${onlineHosts} online · ${offlineHosts} offline${uncheckedHosts ? ` · ${uncheckedHosts} unchecked` : ""}`}
          </span>
        </article>
        <article className="panel summary-card">
          <span className="summary-label">Discovered services</span>
          <strong>{isLoadingServices || services === null ? "—" : services.length}</strong>
          <span className="muted"></span>
        </article>
        <article className="panel summary-card">
          <span className="summary-label">Dependencies</span>
          <strong>{isLoadingServices || dependencyCount === undefined ? "—" : dependencyCount}</strong>
          <span className="muted"></span>
        </article>
        <article className="panel summary-card">
          <span className="summary-label">Last collection</span>
          <strong>
            {isLoadingServices || services === null
              ? "—"
              : lastCollection
                ? new Date(lastCollection).toLocaleDateString()
                : "Never"}
          </strong>
          <span className="muted">
            {lastCollection && !isLoadingServices
              ? new Date(lastCollection).toLocaleTimeString([], {
                  hour: "numeric",
                  minute: "2-digit",
                })
              : services === null
                ? ""
                : "No collection runs yet"}
          </span>
        </article>
      </section>

      {/* <div className="dashboard-panels">
        <section className="panel dashboard-collections">
          <div className="section-heading">
            <div>
              <h2>Recent collections</h2>
            </div>
          </div>
          <div className="table-scroll">
            <table className="dashboard-placeholder-table">
              <thead>
                <tr>
                  <th>Host</th>
                  <th>Connectivity</th>
                  <th>Started</th>
                  <th>Duration</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td colSpan={4}>No collection runs yet.</td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>
        <section className="panel dashboard-status">
          <div className="section-heading">
            <div>
              <h2>System status</h2>
            </div>
          </div>
          <div className="dashboard-status-list">
            {["Head node", "Database", "Collection engine", "API & analysis", "Snapshot storage"].map(
              (item) => (
                <div className="dashboard-status-row" key={item}>
                  <span>{item}</span>
                  <span className="muted">Not available</span>
                </div>
              ),
            )}
          </div>
        </section>
      </div> */}

      <section className="panel dashboard-hosts">
        <div className="section-heading">
          <div>
            <h2>Monitored hosts</h2>
          </div>
          <button className="text-button" onClick={onOpenHosts}>View all hosts →</button>
        </div>
        {isLoadingHosts ? (
          <p className="empty-state">Loading hosts…</p>
        ) : hosts.length > 0 ? (
          <HostTable hosts={hosts} compact />
        ) : (
          <p className="empty-state">No hosts are registered yet.</p>
        )}
      </section>
    </>
  );
}

function HostsPage({
  accessToken,
  hosts,
  hostError,
  hostNotice,
  onDismissNotice,
  isLoadingHosts,
  pendingHostId,
  pendingAction,
  isAddingHost,
  editingHost,
  onSaveHost,
  onCancelAdd,
  onRefresh,
  onEditHost,
  onRemoveHost,
  onHostStatusChange,
  onProvisionToken,
  onCollect,
  onInstallHost,
  onStartAdd,
}: {
  accessToken: string;
  hosts: Host[];
  hostError: string | null;
  hostNotice: string | null;
  onDismissNotice: () => void;
  isLoadingHosts: boolean;
  pendingHostId: number | null;
  pendingAction: HostAction | null;
  isAddingHost: boolean;
  editingHost: Host | null;
  onSaveHost: (event: FormEvent<HTMLFormElement>) => void;
  onCancelAdd: () => void;
  onRefresh: () => void;
  onEditHost: (host: Host) => void;
  onRemoveHost: (host: Host) => void;
  onHostStatusChange: (host: Host, isActive: boolean) => void;
  onProvisionToken: (host: Host) => void;
  onCollect: (host: Host) => void | Promise<void>;
  onInstallHost: (host: Host) => void;
  onStartAdd: () => void;
}) {
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");
  const [services, setServices] = useState<Service[]>([]);
  const [isLoadingServices, setIsLoadingServices] = useState(true);
  const [servicesError, setServicesError] = useState<string | null>(null);
  const [servicesReload, setServicesReload] = useState(0);
  const isEditing = editingHost !== null;

  // Loaded once per visit to the Hosts page (kept while the add/edit form is open)
  useEffect(() => {
    let isCurrent = true;
    apiRequest<Service[]>("/services", { accessToken })
      .then((list) => {
        if (isCurrent) setServices(list);
      })
      .catch((error: unknown) => {
        if (isCurrent) {
          setServicesError(
            requestErrorMessage(error, "Unable to load services. Check the API connection."),
          );
        }
      })
      .finally(() => {
        if (isCurrent) setIsLoadingServices(false);
      });
    return () => {
      isCurrent = false;
    };
  }, [accessToken, servicesReload]);

  function refreshServices() {
    setIsLoadingServices(true);
    setServicesError(null);
    setServicesReload((count) => count + 1);
  }

  // A collection can add services and dependencies, so reload them as soon as it finishes
  async function collectAndRefreshServices(host: Host) {
    await onCollect(host);
    refreshServices();
  }

  if (isAddingHost || isEditing) {
    return (
      <>
        <div className="page-heading">
          <div>
            <h1>{isEditing ? "Edit host" : "Add host"}</h1>
          </div>
        </div>
        {hostError && <p className="form-message error" role="alert">{hostError}</p>}
        <section className="panel form-panel">
          <h2>Host information</h2>
          <form
            key={editingHost?.id ?? "new-host"}
            className="host-form"
            onSubmit={onSaveHost}
          >
            <label>
              SSH User
              <input
                name="ssh_username"
                type="text"
                defaultValue={editingHost?.ssh_username ?? ""}
                placeholder="Username for SSH access"
              />
            </label>
            <label>
              IP address
              <input
                name="ip"
                autoComplete="off"
                defaultValue={editingHost?.ip ?? ""}
                required
              />
            </label>
            <div className="form-actions">
              <button className="secondary-button" type="button" onClick={onCancelAdd}>
                Cancel
              </button>
              <button className="primary-button" type="submit">
                {isEditing ? "Save changes" : "Register host"}
              </button>
            </div>
          </form>
        </section>
      </>
    );
  }

  const normalizedQuery = query.trim().toLowerCase();
  const exactHostnameMatches = normalizedQuery
    ? hosts.filter(
        (host) => String(host.hostname ?? "").toLowerCase() === normalizedQuery,
      )
    : [];
  const hostsToSearch = exactHostnameMatches.length > 0 ? exactHostnameMatches : hosts;
  const filteredHosts = hostsToSearch.filter((host) => {
    const matchesQuery =
      !normalizedQuery ||
      [
        host.hostname,
        host.ip,
        host.subnet_mask,
        host.operating_system,
        host.os_release,
      ].some((value) => String(value ?? "").toLowerCase().includes(normalizedQuery));
    const matchesReachability =
      statusFilter === "all" ||
      (statusFilter === "yes" && host.connection_status === "online") ||
      (statusFilter === "no" && host.connection_status !== "online");

    return matchesQuery && matchesReachability;
  });

  return (
    <>
      <div className="page-heading">
        <div>
          <h1>Hosts</h1>
        </div>
        <button className="primary-button" onClick={onStartAdd}>＋ Add host</button>
      </div>

      {hostError && <p className="form-message error" role="alert">{hostError}</p>}
      {hostNotice && (
        <div className="form-message success" role="status">
          <p>{hostNotice}</p>
          <button className="text-button" onClick={onDismissNotice}>Dismiss</button>
        </div>
      )}
      <section className="panel host-list-panel">
        <div className="section-heading">
          <div>
            <h2>Registered hosts</h2>
          </div>
          <div className="host-toolbar-actions">
            <button
              className="secondary-button icon-button"
              type="button"
              aria-label="Download hosts as CSV"
              title="Download hosts as CSV"
              disabled={filteredHosts.length === 0}
              onClick={() => downloadHostsCsv(filteredHosts)}
            >
              <DownloadIcon />
            </button>
            <button
              className="secondary-button icon-button"
              type="button"
              aria-label={isLoadingHosts ? "Refreshing hosts" : "Refresh hosts"}
              title="Refresh hosts"
              disabled={isLoadingHosts}
              onClick={onRefresh}
            >
              <RefreshIcon />
            </button>
          </div>
        </div>
        <div className="host-filters">
          <label className="host-search">
            <span>Search hosts</span>
            <input
              type="search"
              value={query}
              onChange={(event) => setQuery(event.currentTarget.value)}
              placeholder="Search hostname, IP, or operating system"
            />
          </label>
          <label className="host-status-filter">
            <span>Reachable</span>
            <select
              value={statusFilter}
              onChange={(event) => setStatusFilter(event.currentTarget.value)}
            >
              <option value="all">All hosts</option>
              <option value="yes">Yes</option>
              <option value="no">No</option>
            </select>
          </label>
        </div>
        {isLoadingHosts ? (
          <p className="empty-state">Loading hosts…</p>
        ) : filteredHosts.length > 0 ? (
          <HostTable
            hosts={filteredHosts}
            pendingHostId={pendingHostId}
            pendingAction={pendingAction}
            onEdit={onEditHost}
            onRemove={onRemoveHost}
            onSetStatus={onHostStatusChange}
            onProvisionToken={onProvisionToken}
            onCollect={collectAndRefreshServices}
            onRefresh={onRefresh}
            onInstall={onInstallHost}
          />
        ) 
        : hosts.length > 0 ? (
          // <p className="empty-state">No hosts match these filters.</p>
          <p className="empty-state"></p>
        ) : (
          // <p className="empty-state">No hosts are registered yet. Add a host to get started.</p>
          <p className="empty-state"></p>

        )
        }
      </section>

      <section className="panel services-panel">
        <div className="section-heading">
          <div>
            <h2>Running services</h2>
          </div>
          <div className="host-toolbar-actions">
            <button
              className="secondary-button icon-button"
              type="button"
              aria-label={isLoadingServices ? "Refreshing services" : "Refresh services"}
              title="Refresh services"
              disabled={isLoadingServices}
              onClick={refreshServices}
            >
              <RefreshIcon />
            </button>
          </div>
        </div>
        {servicesError ? (
          <p className="form-message error" role="alert">{servicesError}</p>
        ) : isLoadingServices ? (
          <p className="empty-state">Loading services…</p>
        ) : services.length > 0 ? (
          <ServiceTable services={services} />
        ) : (
          <p className="empty-state"></p>
        )}
      </section>
    </>
  );
}

// "postgresql — db-02:5432": the target service and where it runs
function dependencyTarget(dependency: ServiceDependency): string {
  const name = dependency.target_service ?? dependency.protocol ?? "Unknown service";
  const host = dependency.target_host ?? dependency.target_as_written ?? "unknown host";
  const where = dependency.target_port === null ? host : `${host}:${dependency.target_port}`;
  return `${name} — ${where}`;
}

function dependencyDetails(dependency: ServiceDependency): string {
  const evidence =
    dependency.configured && dependency.observed
      ? "configured and observed"
      : dependency.observed
        ? "observed"
        : dependency.configured
          ? "configured"
          : null;
  const resolution =
    dependency.target_service_id === null
      ? "unresolved"
      : dependency.target_is_discovered
        ? "host not enrolled"
        : null;
  return [dependency.kind, evidence, resolution].filter(Boolean).join(" · ");
}

function formatSeenAt(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

type DependencyTooltip = {
  serviceId: number;
  left: number;
  top?: number;
  bottom?: number;
};

export function ServiceTable({ services }: { services: Service[] }) {
  const [tooltip, setTooltip] = useState<DependencyTooltip | null>(null);

  // A fixed tooltip would drift from its row on scroll, so close it instead
  useEffect(() => {
    if (!tooltip) return;
    const close = () => setTooltip(null);
    const closeOnEscape = (event: KeyboardEvent) => {
      if (event.key === "Escape") close();
    };
    window.addEventListener("scroll", close, true);
    window.addEventListener("resize", close);
    window.addEventListener("keydown", closeOnEscape);
    return () => {
      window.removeEventListener("scroll", close, true);
      window.removeEventListener("resize", close);
      window.removeEventListener("keydown", closeOnEscape);
    };
  }, [tooltip]);

  // Fixed positioning escapes the table's scroll container, which would clip the last rows
  function openTooltip(service: Service, trigger: HTMLElement) {
    const rect = trigger.getBoundingClientRect();
    const opensAbove = rect.bottom > window.innerHeight * 0.6;
    setTooltip({
      serviceId: service.service_id,
      left: rect.left,
      ...(opensAbove
        ? { bottom: window.innerHeight - rect.top + 6 }
        : { top: rect.bottom + 6 }),
    });
  }

  return (
    <div className="table-scroll">
      <table className="service-table">
        <thead>
          <tr>
            <th>Host</th>
            <th>Service</th>
            <th>Type</th>
            <th>Port</th>
            <th>Bind address</th>
            <th>Process</th>
            <th>Dependencies</th>
            <th>Last seen</th>
          </tr>
        </thead>
        <tbody>
          {services.map((service) => {
            const tooltipId = `service-dependencies-${service.service_id}`;
            const isOpen = tooltip?.serviceId === service.service_id;

            return (
              <tr key={service.service_id}>
                <td>{service.host}</td>
                <td>
                  <button
                    className="service-name"
                    type="button"
                    aria-describedby={isOpen ? tooltipId : undefined}
                    onMouseEnter={(event) => openTooltip(service, event.currentTarget)}
                    onMouseLeave={() => setTooltip(null)}
                    onFocus={(event) => openTooltip(service, event.currentTarget)}
                    onBlur={() => setTooltip(null)}
                    onClick={(event) =>
                      isOpen ? setTooltip(null) : openTooltip(service, event.currentTarget)
                    }
                  >
                    {service.service_name}
                  </button>
                  {isOpen && (
                    <div
                      id={tooltipId}
                      className="dependency-tooltip"
                      role="tooltip"
                      style={{ left: tooltip.left, top: tooltip.top, bottom: tooltip.bottom }}
                    >
                      <strong>{service.service_name} depends on</strong>
                      {service.dependencies.length === 0 ? (
                        <span className="dependency-none">No dependencies recorded.</span>
                      ) : (
                        <ul>
                          {service.dependencies.map((dependency) => (
                            <li key={dependency.dependency_id}>
                              <span className="dependency-target">
                                {dependencyTarget(dependency)}
                              </span>
                              <span className="dependency-meta">
                                {dependencyDetails(dependency)}
                              </span>
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                  )}
                </td>
                <td>{service.service_type}</td>
                <td>{service.service_port ?? "—"}</td>
                <td>{service.bind_address ?? "—"}</td>
                <td>{service.process_name ?? "—"}</td>
                <td>{service.dependencies.length}</td>
                <td>{formatSeenAt(service.last_seen_at)}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function DownloadIcon() {
  return (
    <svg aria-hidden="true" viewBox="0 0 24 24" fill="none">
      <path d="M12 3v12m0 0 4-4m-4 4-4-4M5 17v4h14v-4" />
    </svg>
  );
}

function RefreshIcon() {
  return (
    <svg aria-hidden="true" viewBox="0 0 24 24" fill="none">
      <path d="M20 7v5h-5M4 17v-5h5" />
      <path d="M5.6 9a7 7 0 0 1 11.6-2L20 12M4 12l2.8 5a7 7 0 0 0 11.6-2" />
    </svg>
  );
}

function CloseIcon() {
  return (
    <svg aria-hidden="true" viewBox="0 0 24 24" fill="none">
      <path d="m6 6 12 12M18 6 6 18" />
    </svg>
  );
}
// Fallback for pages served over plain HTTP, where navigator.clipboard is unavailable
function copyWithSelection(text: string): boolean {
  const previouslyFocused = document.activeElement as HTMLElement | null;
  const textarea = document.createElement("textarea");
  textarea.value = text;
  textarea.setAttribute("readonly", "");
  textarea.style.position = "fixed";
  textarea.style.opacity = "0";
  document.body.appendChild(textarea);
  textarea.select();
  try {
    return document.execCommand("copy");
  } catch {
    return false;
  } finally {
    document.body.removeChild(textarea);
    previouslyFocused?.focus();
  }
}

function InstallInstructionsDialog({
  host,
  accessToken,
  onClose,
}: {
  host: Host;
  accessToken: string;
  onClose: () => void;
}) {
  const [sshKey, setSshKey] = useState<SshKey | null>(null);
  const [sshKeyError, setSshKeyError] = useState<string | null>(null);
  const [hostKey, setHostKey] = useState<HostKeyInfo | null>(null);
  const [hostKeyError, setHostKeyError] = useState<string | null>(null);
  const [isTrusting, setIsTrusting] = useState(false);
  const [copyError, setCopyError] = useState<string | null>(null);
  const [copiedCommand, setCopiedCommand] = useState<string | null>(null);
  const closeButtonRef = useRef<HTMLButtonElement>(null);
  const hostLabel = host.hostname ?? host.ip;

  useEffect(() => {
    let isCurrent = true;
    closeButtonRef.current?.focus();
    apiRequest<SshKey>("/ssh-key")
      .then((key) => {
        if (isCurrent) setSshKey(key);
      })
      .catch((error: unknown) => {
        if (isCurrent) {
          setSshKeyError(requestErrorMessage(error, "Unable to load the RootMap SSH key."));
        }
      });
    return () => {
      isCurrent = false;
    };
  }, []);

  useEffect(() => {
    let isCurrent = true;
    apiRequest<HostKeyInfo>(`/hosts/${host.id}/host-key`)
      .then((info) => {
        if (isCurrent) setHostKey(info);
      })
      .catch((error: unknown) => {
        if (isCurrent) {
          setHostKeyError(requestErrorMessage(error, "Unable to read the host key."));
        }
      });
    return () => {
      isCurrent = false;
    };
  }, [host.id]);

  async function trustHost() {
    if (!hostKey) return;
    setIsTrusting(true);
    setHostKeyError(null);
    try {
      const trusted = await apiRequest<HostKeyInfo>(`/hosts/${host.id}/host-key`, {
        method: "POST",
        body: { fingerprint: hostKey.fingerprint },
        accessToken,
      });
      setHostKey(trusted);
    } catch (error) {
      setHostKeyError(requestErrorMessage(error, "Unable to trust the host key."));
    } finally {
      setIsTrusting(false);
    }
  }

  async function copyCommand(label: string, command: string) {
    setCopyError(null);
    setCopiedCommand(null);

    let copied = false;
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(command);
        copied = true;
      }
    } catch {
      // permission denied or insecure context: fall through to the fallback
    }
    if (!copied) copied = copyWithSelection(command);

    if (copied) {
      setCopiedCommand(label);
    } else {
      setCopyError(`Unable to copy the ${label}. Select and copy it manually.`);
    }
  }

  const keyInstallCommand = sshKey
    ? `mkdir -p ~/.ssh && echo '${sshKey.public_key}' >> ~/.ssh/authorized_keys`
    : null;

  return (
    <div
      className="install-dialog-backdrop"
      role="presentation"
      onClick={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
      onKeyDown={(event) => {
        if (event.key === "Escape") onClose();
      }}
    >
      <section
        className="install-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="install-dialog-title"
      >
        <div className="install-dialog-heading">
          <div>
            <h2 id="install-dialog-title">Install {hostLabel}</h2>
            <p>Host ID {host.id}</p>
          </div>
          <button
            ref={closeButtonRef}
            className="secondary-button icon-button"
            type="button"
            aria-label="Close install instructions"
            onClick={onClose}
          >
            <CloseIcon />
          </button>
        </div>
        <div className="form-message success">
          <p>1. As root on {hostLabel}, add the RootMap SSH key:</p>
          {keyInstallCommand && (
            <InstallCommand
              label="SSH key command"
              command={keyInstallCommand}
              isCopied={copiedCommand === "SSH key command"}
              onCopy={copyCommand}
            />
          )}
          {sshKeyError ? (
            <p className="install-instructions-error" role="alert">
              Unable to load the RootMap SSH key: {sshKeyError}
            </p>
          ) : !sshKey ? (
            <p role="status">Loading the RootMap SSH key…</p>
          ) : null}

          <p>2. Confirm the host key of {hostLabel}:</p>
          {hostKey?.status === "trusted" && (
            <p role="status">
              Host key trusted ({hostKey.key_type} {hostKey.fingerprint}).
            </p>
          )}
          {hostKey?.status === "unknown" && (
            <>
              <InstallCommand
                label="Host key verification command"
                command={`ssh-keygen -lf /etc/ssh/ssh_host_${hostKey.key_type.split('-').at(-1)}_key.pub`}
                isCopied={copiedCommand === "Host key verification command"}
                onCopy={copyCommand}
              />
              <p>
                Expected Output: <code>{hostKey.fingerprint}</code>
              </p>
              <button
                className="secondary-button"
                type="button"
                disabled={isTrusting}
                onClick={() => void trustHost()}
              >
                {isTrusting ? "Trusting…" : "Trust this host"}
              </button>
            </>
          )}
          {hostKey?.status === "changed" && (
            <p className="install-instructions-error" role="alert">
              A different host key is already saved for {hostLabel}. If the host was
              reinstalled, remove the old entry and try again; otherwise do not continue.
            </p>
          )}
          {!hostKey && !hostKeyError && <p role="status">Checking the host key…</p>}
          {hostKeyError && (
            <p className="install-instructions-error" role="alert">{hostKeyError}</p>
          )}

          <p>3. Click <strong>Provision token</strong>, then <strong>Collect now</strong>.</p>
        </div>
        {copyError && <p className="form-message error" role="alert">{copyError}</p>}
        {copiedCommand && (
          <p className="install-copy-status" role="status">
            {copiedCommand} copied.
          </p>
        )}
      </section>
    </div>
  );
}

function InstallCommand({
  label,
  command,
  isCopied,
  onCopy,
}: {
  label: string;
  command: string;
  isCopied: boolean;
  onCopy: (label: string, command: string) => void;
}) {
  return (
    <div className="install-command-row">
      <code className="command">{command}</code>
      <button
        className="secondary-button install-copy-button"
        type="button"
        aria-label={`Copy ${label}`}
        onClick={() => onCopy(label, command)}
      >
        {isCopied ? "Copied" : "Copy"}
      </button>
    </div>
  );
}

function OutlinePage({
  layout,
  title,
}: {
  layout: "collections" | "dependency-graph";
  title: string;
}) {
  return (
    <>
      <div className="page-heading">
        <div>
          <h1>{title}</h1>
        </div>
      </div>
      {layout === "collections" && (
        <section className="panel outline-list-panel">
          <div className="section-heading">
            <h2>Collection history</h2>
          </div>
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Host</th>
                  <th>Status</th>
                  <th>Started</th>
                  <th>Duration</th>
                  <th>Result</th>
                </tr>
              </thead>
            </table>
          </div>
          <p className="empty-state"></p>
        </section>
      )}
      {layout === "dependency-graph" && (
        <section className="panel graph-outline">
          <div className="graph-placeholder">
            <span className="outline-icon" aria-hidden="true">◇</span>
            <h2>Saved dependency graph</h2>
          </div>
          {/* <aside className="graph-outline-sidebar">
            <h2>Node types</h2>
            <ul className="node-type-list">
              <li><span className="node-dot host-node" />Host</li>
              <li><span className="node-dot service-node" />Service</li>
              <li><span className="node-dot database-node" />Database</li>
              <li><span className="node-dot storage-node" />Storage</li>
            </ul>
            <div className="outline-divider" />
            <h2>Selected component</h2>
          </aside>*/}
        </section>
      )}
    </>
  );
}

// Display saved hosts in a table
export function HostTable({
  hosts,
  compact = false,
  pendingHostId = null,
  pendingAction = null,
  onEdit,
  onRemove,
  onSetStatus,
  onProvisionToken,
  onCollect,
  onRefresh,
  onInstall,
}: {
  hosts: Host[];
  compact?: boolean;
  pendingHostId?: number | null;
  pendingAction?: HostAction | null;
  onEdit?: (host: Host) => void;
  onRemove?: (host: Host) => void;
  onSetStatus?: (host: Host, isActive: boolean) => void;
  onProvisionToken?: (host: Host) => void;
  onCollect?: (host: Host) => void | Promise<void>;
  onRefresh?: () => void;
  onInstall?: (host: Host) => void;
}) {
  return (
    <div className="table-scroll">
      <table>
        <thead>
          <tr>
            <th>ID</th>
            <th>Hostname</th>
            <th>IP/Subnet</th>
            <th>Operating system</th>
            <th>Reachable</th>
            <th>Active</th>
            {!compact && <th>SSH username</th>}
            {!compact && <th>SSH port</th>}
            {!compact &&
              onEdit &&
              (onRemove || onSetStatus || onProvisionToken || onCollect || onInstall) && (
                <th>Actions</th>
              )}
          </tr>
        </thead>
        <tbody>
          {hosts.map((host) => {
            const isReachable = host.connection_status === "online";
            const connectionStatus = isReachable ? "online" : "offline";
            const statusLabel = isReachable ? "Yes" : "No";

            return (
              <tr key={host.id}>
                <td>{host.id}</td>
                <td>{host.hostname}</td>
                <td>{host.ip}/{host.subnet_mask ?? "—"}</td>
                <td>{`${host.operating_system ?? ""} ${host.os_release ?? ""}`.trim()}</td>
                <td>
                  <span
                    className={`status-badge is-${connectionStatus}`}
                    role="status"
                    aria-label={statusLabel}
                  >
                    <span className="status-dot" />
                    {statusLabel}
                  </span>
                </td>
                <td>
                  <span
                    className={`status-badge is-${host.is_active ? "active" : "inactive"}`}
                    role="status"
                    aria-label={host.is_active ? "Active" : "Inactive"}
                  >
                    <span className="status-dot" />
                    {host.is_active ? "Yes" : "No"}
                  </span>
                </td>
                {!compact && <td>{host.ssh_username}</td>}
                {!compact && <td>{host.ssh_port}</td>}
                {!compact &&
                  onEdit &&
                  (onRemove || onSetStatus || onProvisionToken || onCollect || onInstall) && (
                  <td>
                    <select
                      className="host-action-chip"
                      aria-label={`Host actions for ${host.hostname}`}
                      aria-busy={pendingHostId === host.id && pendingAction !== null}
                      defaultValue=""
                      disabled={pendingHostId === host.id}
                      onChange={(event) => {
                        const action = event.currentTarget.value;
                        event.currentTarget.value = "";

                        switch (action) {
                          case "edit":
                            onEdit?.(host);
                            break;
                          case "provision-token":
                            onProvisionToken?.(host);
                            break;
                          case "collect":
                            void Promise.resolve(onCollect?.(host)).then(() => onRefresh?.());
                            break;
                          case "install":
                            onInstall?.(host);
                            break;
                          case "status":
                            onSetStatus?.(host, !host.is_active);
                            break;
                          case "remove":
                            onRemove?.(host);
                            break;
                        }
                      }}
                    >
                      <option value="" disabled hidden>Actions</option>
                      <option value="edit">Edit</option>
                      {onInstall && <option value="install">Install</option>}
                      {onProvisionToken && (
                        <option value="provision-token" disabled={!host.is_active}>
                          {host.has_token ? "Rotate token" : "Provision token"}
                        </option>
                      )}
                      {onCollect && (
                        <option
                          value="collect"
                          disabled={!host.has_token || !host.is_active}
                          title={host.has_token ? undefined : "Provision a token first"}
                        >
                          Collect now
                        </option>
                      )}
                      {onSetStatus && (
                        <option value="status">
                          {host.is_active ? "Deactivate" : "Reactivate"}
                        </option>
                      )}
                      {onRemove && <option value="remove">Remove host</option>}
                    </select>
                  </td>
                )}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

export default App;