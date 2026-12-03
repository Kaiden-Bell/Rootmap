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
  hostname: string;
  ip: string;
  operating_system: string;
  os_release: string;
  subnet_mask: number | null;
  collection_interval: number;
  is_active: boolean;
  ssh_port: number;
  connection_status?: "online" | "offline" | "unknown";
  ssh_username: string | null;
};

type SshKey = {
  public_key: string;
  fingerprint: string;
  path: string;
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
    { label: "IP address", value: (host) => host.ip },
    { label: "Operating system", value: (host) => host.operating_system },
    { label: "OS release", value: (host) => host.os_release },
    { label: "Subnet mask", value: (host) => host.subnet_mask },
    { label: "Collection interval (s)", value: (host) => host.collection_interval },
    { label: "Connectivity", value: (host) => host.connection_status ?? "Unknown" },
    { label: "SSH port", value: (host) => host.ssh_port },
    { label: "SSH user", value: (host) => host.ssh_username },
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
  const [hostError, setHostError] = useState<string | null>(null);
  const [addedHost, setAddedHost] = useState<Host | null>(null);
  const [isLoadingHosts, setIsLoadingHosts] = useState(false);
  const [pendingHostId, setPendingHostId] = useState<number | null>(null);
  const [pendingAction, setPendingAction] = useState<HostAction | null>(null);
  const [hostNotice, setHostNotice] = useState<string | null>(null);
  const [loginError, setLoginError] = useState<string | null>(null);
  const [passwordError, setPasswordError] = useState<string | null>(null);
  const [logoutError, setLogoutError] = useState<string | null>(null);
  const [isSigningOut, setIsSigningOut] = useState(false);
  const hostsRequestGeneration = useRef(0);
  const breadcrumbItems = isAddingHost
    ? ["Hosts", "Add host"]
    : editingHost
      ? ["Hosts", "Edit host"]
      : [pageLabels[activePage]];

  useEffect(() => {
    document.documentElement.dataset.theme = isDarkMode ? "dark" : "light";
    window.localStorage.setItem("rootmap-theme", isDarkMode ? "dark" : "light");
  }, [isDarkMode]);

  // Load saved hosts when dashboard opens
  useEffect(() => {
    if (screen !== "dashboard") return;
    let isCurrent = true;
    let isLoading = false;
    const requestGeneration = hostsRequestGeneration;

    async function loadHosts() {
      if (isLoading) return;
      isLoading = true;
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
        isLoading = false;
        if (isCurrent && generation === requestGeneration.current) setIsLoadingHosts(false);
      }
    }

    void loadHosts();
    const refreshInterval = window.setInterval(() => void loadHosts(), 30_000);
    return () => {
      isCurrent = false;
      requestGeneration.current++;
      window.clearInterval(refreshInterval);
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
    const subnetMask = String(form.get("subnet_mask") ?? "").trim();
    const body = {
      hostname: String(form.get("hostname") ?? "").trim(),
      ip: String(form.get("ip") ?? "").trim(),
      operating_system: String(form.get("operating_system") ?? "").trim(),
      os_release: String(form.get("os_release") ?? "").trim(),
      subnet_mask: subnetMask ? Number(subnetMask) : null,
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
      if (!editingHost) setAddedHost(savedHost);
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
          currentHost.id === updatedHost.id ? updatedHost : currentHost,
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
          currentHost.id === updatedHost.id ? updatedHost : currentHost,
        ),
      );
      if (addedHost?.id === host.id) setAddedHost(null);
      setHostNotice(
        `Token ${host.ssh_username ? "rotated" : "installed"} on ${host.hostname}.`,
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
      setHostNotice(
        result.scan_id === null
          ? `Collected ${host.hostname}.`
          : `Collected ${host.hostname} (scan ${result.scan_id}).`,
      );
    } catch (error) {
      setHostError(
        requestErrorMessage(
          error,
          `Unable to collect from ${host.hostname}. Check the API connection.`,
        ),
      );
    } finally {
      setPendingHostId(null);
      setPendingAction(null);
    }
  }

  if (screen === "login") {
    return (
      <AuthLayout>
        <div className="auth-intro">
          <h1>Welcome to RootMap</h1>
          <p className="muted">Sign in to review your infrastructure and monitored hosts.</p>
        </div>
        <section className="panel auth-panel">
          <h2>Sign in</h2>
          <p className="muted">Use your RootMap administrator account.</p>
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
        <p className="auth-security-note">
          <span className="status-dot" />
          Your infrastructure data stays on this device.
        </p>
      </AuthLayout>
    );
  }

  if (screen === "change-password") {
    return (
      <AuthLayout>
        <div className="auth-intro">
          <span className="auth-kicker">FIRST-TIME SETUP</span>
          <h1>Secure your administrator account.</h1>
          <p className="muted">Choose a new password to finish setting up RootMap.</p>
        </div>
        <section className="panel auth-panel">
          <h2>Update password</h2>
          <p className="muted">Use at least 8 characters.</p>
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
        <p className="auth-security-note">
          <span className="status-dot" />
          Your infrastructure data stays on this device.
        </p>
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
              <span className={`nav-icon nav-icon-${page}`} aria-hidden="true" />
              {pageLabels[page]}
            </button>
          ))}
        </nav>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div className="breadcrumb">
            {breadcrumbItems.map((item, index) => (
              <span key={item}>
                {index > 0 && <span aria-hidden="true"> / </span>}
                {item}
              </span>
            ))}
          </div>
          <div className="account-menu">
            <span className="account-avatar" aria-hidden="true">
              {username.charAt(0).toUpperCase()}
            </span>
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
              hosts={hosts}
              hostError={hostError}
              isLoadingHosts={isLoadingHosts}
              onOpenHosts={() => setActivePage("hosts")}
            />
          )}
          {activePage === "hosts" && (
            <HostsPage
              hosts={hosts}
              hostError={hostError}
              hostNotice={hostNotice}
              onDismissNotice={() => setHostNotice(null)}
              addedHost={addedHost}
              onDismissAdded={() => setAddedHost(null)}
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
                setAddedHost(null);
              }}
              onRemoveHost={handleRemoveHost}
              onHostStatusChange={handleHostStatusChange}
              onProvisionToken={handleProvisionToken}
              onCollect={handleCollect}
              onStartAdd={() => {
                setIsAddingHost(true);
                setEditingHost(null);
                setHostError(null);
                setHostNotice(null);
                setAddedHost(null);
              }}
            />
          )}
          {activePage === "collections" && (
            <OutlinePage
              layout="collections"
              title="Collections"
              description="Review collection runs and the infrastructure data gathered from your hosts."
              detail="Collection history will appear here when collection scheduling is available."
            />
          )}
          {activePage === "dependency-graph" && (
            <OutlinePage
              layout="dependency-graph"
              title="Dependency Graph"
              description="Explore discovered services and the verified relationships between them."
              detail="A dependency graph will appear here when service discovery is available."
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
          <p className="muted">Manage your account and application preferences.</p>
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
            <p className="muted">
              {isDarkMode ? "Dark theme is active." : "Light theme is active."}
            </p>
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
      <section className="auth-story">
        <Brand />
        <div className="auth-story-content">
          <p className="auth-kicker">INFRASTRUCTURE, IN VIEW</p>
          <h2>Understand your infrastructure.</h2>
          <p>
            Discover hosts, map service dependencies, and trace every
            connection back to its evidence.
          </p>
          <NetworkMark
            className="network-art"
            role="img"
            aria-label="Connected infrastructure diagram"
          />
        </div>
      </section>
      <section className="auth-main">{children}</section>
    </main>
  );
}

function Brand() {
  return (
    <div className="brand">
      <span className="brand-mark" aria-hidden="true">
        <NetworkMark className="brand-mark-art" />
      </span>
      <span>
        <strong>RootMap</strong>
        <small>Discover. Understand. Simplify.</small>
      </span>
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
  hosts,
  hostError,
  isLoadingHosts,
  onOpenHosts,
}: {
  hosts: Host[];
  hostError: string | null;
  isLoadingHosts: boolean;
  onOpenHosts: () => void;
}) {
  const onlineHosts = hosts.filter((host) => host.connection_status === "online").length;
  const offlineHosts = hosts.filter((host) => host.connection_status === "offline").length;
  const uncheckedHosts = hosts.length - onlineHosts - offlineHosts;

  return (
    <>
      <div className="page-heading">
        <div>
          <p className="eyebrow">Overview</p>
          <h1>Dashboard</h1>
          <p className="muted">An overview of your registered infrastructure.</p>
        </div>
      </div>

      {hostError && <p className="form-message error" role="alert">{hostError}</p>}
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
        <article className="panel summary-card is-placeholder">
          <span className="summary-label">Discovered services</span>
          <strong>—</strong>
          <span className="muted">Available after host collection</span>
        </article>
        <article className="panel summary-card is-placeholder">
          <span className="summary-label">Dependencies</span>
          <strong>—</strong>
          <span className="muted">Available after service discovery</span>
        </article>
        <article className="panel summary-card is-placeholder">
          <span className="summary-label">Last collection</span>
          <strong>—</strong>
          <span className="muted">No collection history yet</span>
        </article>
      </section>

      <div className="dashboard-panels">
        <section className="panel dashboard-collections">
          <div className="section-heading">
            <div>
              <h2>Recent collections</h2>
              <p className="muted">Collection activity will appear here.</p>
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
              <p className="muted">Status details will be available as monitoring is added.</p>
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
      </div>

      <section className="panel dashboard-hosts">
        <div className="section-heading">
          <div>
            <h2>Monitored hosts</h2>
            <p className="muted">Registered systems and their SSH connectivity.</p>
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
  hosts,
  hostError,
  hostNotice,
  onDismissNotice,
  addedHost,
  onDismissAdded,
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
  onStartAdd,
}: {
  hosts: Host[];
  hostError: string | null;
  hostNotice: string | null;
  onDismissNotice: () => void;
  addedHost: Host | null;
  onDismissAdded: () => void;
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
  onCollect: (host: Host) => void;
  onStartAdd: () => void;
}) {
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");
  const isEditing = editingHost !== null;

  if (isAddingHost || isEditing) {
    return (
      <>
        <div className="page-heading">
          <div>
            <p className="eyebrow">Hosts / {isEditing ? "Edit host" : "Add host"}</p>
            <h1>{isEditing ? "Edit host" : "Add host"}</h1>
            <p className="muted">
              {isEditing
                ? "Update the registered host information."
                : "Register a host to include it in your infrastructure."}
            </p>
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
              Hostname
              <input
                name="hostname"
                autoComplete="off"
                defaultValue={editingHost?.hostname ?? ""}
                required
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
            <label>
              Operating system
              <input
                name="operating_system"
                placeholder="Ubuntu"
                defaultValue={editingHost?.operating_system ?? ""}
                required
              />
            </label>
            <label>
              OS release
              <input
                name="os_release"
                placeholder="24.04"
                defaultValue={editingHost?.os_release ?? ""}
                required
              />
            </label>
            <label>
              Subnet mask
              <input
                name="subnet_mask"
                type="number"
                min="0"
                max="128"
                defaultValue={editingHost?.subnet_mask ?? ""}
                placeholder="Optional CIDR prefix, e.g. 24"
              />
            </label>
            <p className="field-note">
              Subnet mask is the CIDR prefix length, not a dotted-decimal value.
            </p>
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
        host.operating_system,
        host.os_release,
      ].some((value) => String(value ?? "").toLowerCase().includes(normalizedQuery));
    const matchesStatus =
      statusFilter === "all" ||
      (statusFilter === "online" && host.connection_status === "online") ||
      (statusFilter === "offline" && host.connection_status === "offline") ||
      (statusFilter === "unknown" &&
        (!host.connection_status || host.connection_status === "unknown"));

    return matchesQuery && matchesStatus;
  });

  return (
    <>
      <div className="page-heading">
        <div>
          <p className="eyebrow">Infrastructure</p>
          <h1>Hosts</h1>
          <p className="muted">Register and manage the hosts in your environment.</p>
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
      {addedHost && <AddedHostNotice host={addedHost} onDismiss={onDismissAdded} />}
      <section className="panel host-list-panel">
        <div className="section-heading">
          <div>
            <h2>Registered hosts</h2>
            <p className="muted">
              Showing {filteredHosts.length} of {hosts.length} registered{" "}
              {hosts.length === 1 ? "host" : "hosts"}.
            </p>
          </div>
          <div className="host-toolbar-actions">
            <button
              className="secondary-button"
              type="button"
              disabled={filteredHosts.length === 0}
              onClick={() => downloadHostsCsv(filteredHosts)}
            >
              Export CSV
            </button>
            <button
              className="secondary-button"
              type="button"
              disabled={isLoadingHosts}
              onClick={onRefresh}
            >
              {isLoadingHosts ? "Refreshing…" : "Refresh"}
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
            <span>Connectivity</span>
            <select
              value={statusFilter}
              onChange={(event) => setStatusFilter(event.currentTarget.value)}
            >
              <option value="all">All hosts</option>
              <option value="online">Online</option>
              <option value="offline">Offline</option>
              <option value="unknown">Unknown</option>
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
            onCollect={onCollect}
          />
        ) : hosts.length > 0 ? (
          <p className="empty-state">No hosts match these filters.</p>
        ) : (
          <p className="empty-state">No hosts are registered yet. Add a host to get started.</p>
        )}
      </section>
    </>
  );
}

// Next steps after adding a host: install the server key, then provision
function AddedHostNotice({ host, onDismiss }: { host: Host; onDismiss: () => void }) {
  const [sshKey, setSshKey] = useState<SshKey | null>(null);

  useEffect(() => {
    let isCurrent = true;
    apiRequest<SshKey>("/ssh-key")
      .then((key) => {
        if (isCurrent) setSshKey(key);
      })
      .catch(() => {
        // The key is also printed by install_backend.sh; the notice still works without it
      });
    return () => {
      isCurrent = false;
    };
  }, []);

  return (
    <div className="form-message success" role="status">
      <p>
        Added {host.hostname} as host ID <strong>{host.id}</strong>. Next, on{" "}
        {host.hostname} as root, install the RootMap SSH key:
      </p>
      <code className="command">
        mkdir -p ~/.ssh && echo '{sshKey?.public_key ?? "<key printed by install_backend.sh>"}'
        {" >> ~/.ssh/authorized_keys"}
      </code>
      <p>Then on the head node, as root, trust the host and test the key:</p>
      <code className="command">
        ssh -i {sshKey?.path ?? "/root/.config/rootmap/id_ed25519"} root@{host.ip} true
      </code>
      <p>
        Then click <strong>Provision token</strong>, and <strong>Collect now</strong>.
      </p>
      <button className="text-button" onClick={onDismiss}>Dismiss</button>
    </div>
  );
}

function OutlinePage({
  layout,
  title,
  description,
  detail,
}: {
  layout: "collections" | "dependency-graph";
  title: string;
  description: string;
  detail: string;
}) {
  return (
    <>
      <div className="page-heading">
        <div>
          <p className="eyebrow">Infrastructure</p>
          <h1>{title}</h1>
          <p className="muted">{description}</p>
        </div>
      </div>
      {layout === "collections" && (
        <section className="panel outline-list-panel">
          <div className="section-heading">
            <div>
              <h2>Collection history</h2>
              <p className="muted">Collection runs from registered hosts.</p>
            </div>
            <button className="primary-button" type="button" disabled>
              New collection
            </button>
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
          <p className="empty-state">{detail}</p>
        </section>
      )}
      {layout === "dependency-graph" && (
        <section className="panel graph-outline">
          <div className="graph-placeholder">
            <span className="outline-icon" aria-hidden="true">◇</span>
            <h2>Saved dependency graph</h2>
            <p className="muted">{detail}</p>
          </div>
          <aside className="graph-outline-sidebar">
            <h2>Node types</h2>
            <ul className="node-type-list">
              <li><span className="node-dot host-node" />Host</li>
              <li><span className="node-dot service-node" />Service</li>
              <li><span className="node-dot database-node" />Database</li>
              <li><span className="node-dot storage-node" />Storage</li>
            </ul>
            <div className="outline-divider" />
            <h2>Selected component</h2>
            <p className="muted">Select a component to review its details and evidence.</p>
          </aside>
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
}: {
  hosts: Host[];
  compact?: boolean;
  pendingHostId?: number | null;
  pendingAction?: HostAction | null;
  onEdit?: (host: Host) => void;
  onRemove?: (host: Host) => void;
  onSetStatus?: (host: Host, isActive: boolean) => void;
  onProvisionToken?: (host: Host) => void;
  onCollect?: (host: Host) => void;
}) {
  const busyLabel = (host: Host, action: HostAction) =>
    pendingHostId === host.id && pendingAction === action;

  return (
    <div className="table-scroll">
      <table>
        <thead>
          <tr>
            <th>ID</th>
            <th>Hostname</th>
            <th>IP address</th>
            <th>Operating system</th>
            {!compact && <th>OS release</th>}
            {!compact && <th>Subnet mask</th>}
            {!compact && <th>Collection interval</th>}
            <th>Activity</th>
            <th>Connectivity</th>
            {!compact && <th>SSH port</th>}
            {!compact &&
              onEdit &&
              (onRemove || onSetStatus || onProvisionToken || onCollect) && (
                <th>Actions</th>
              )}
          </tr>
        </thead>
        <tbody>
          {hosts.map((host) => (
            <tr key={host.id}>
              <td>{host.id}</td>
              <td>{host.hostname}</td>
              <td>{host.ip}</td>
              <td>{host.operating_system}</td>
              {!compact && <td>{host.os_release}</td>}
              {!compact && <td>{host.subnet_mask ?? "—"}</td>}
              {!compact && <td>{host.collection_interval} sec</td>}
              <td>
                <span
                  className={`status-badge${host.is_active ? " is-active" : " is-inactive"}`}
                  role="status"
                  aria-label={host.is_active ? "Active" : "Inactive"}
                >
                  <span className="status-dot" />
                  {host.is_active ? "Active" : "Inactive"}
                </span>
              </td>
              <td>
                <span
                  className={`status-badge is-${host.connection_status ?? "unknown"}`}
                  role="status"
                  aria-label={
                    host.connection_status === "online"
                      ? "Online"
                      : host.connection_status === "offline"
                        ? "Offline"
                        : "Unknown"
                  }
                >
                  <span className="status-dot" />
                  {host.connection_status === "online"
                    ? "Online"
                    : host.connection_status === "offline"
                      ? "Offline"
                      : "Unknown"}
                </span>
              </td>
              {!compact && <td>{host.ssh_port}</td>}
              {!compact &&
                onEdit &&
                (onRemove || onSetStatus || onProvisionToken || onCollect) && (
                <td>
                  <div className="host-row-actions">
                    <button
                      className="row-action"
                      type="button"
                      aria-label={`Edit ${host.hostname}`}
                      onClick={() => onEdit(host)}
                    >
                      Edit
                    </button>
                    {onProvisionToken && (
                      <button
                        className="row-action"
                        type="button"
                        disabled={pendingHostId === host.id || !host.is_active}
                        aria-label={`${host.ssh_username ? "Rotate" : "Provision"} token for ${host.hostname}`}
                        onClick={() => onProvisionToken(host)}
                      >
                        {busyLabel(host, "token")
                          ? "Provisioning…"
                          : host.ssh_username
                            ? "Rotate token"
                            : "Provision token"}
                      </button>
                    )}
                    {onCollect && (
                      <button
                        className="row-action"
                        type="button"
                        disabled={
                          pendingHostId === host.id || !host.is_active || !host.ssh_username
                        }
                        aria-label={`Collect now from ${host.hostname}`}
                        title={host.ssh_username ? undefined : "Provision a token first"}
                        onClick={() => onCollect(host)}
                      >
                        {busyLabel(host, "collect") ? "Collecting…" : "Collect now"}
                      </button>
                    )}
                    {onSetStatus && (
                      <button
                        className={`row-action${host.is_active ? " is-danger" : ""}`}
                        type="button"
                        disabled={pendingHostId === host.id}
                        aria-label={`${host.is_active ? "Deactivate" : "Reactivate"} ${host.hostname}`}
                        onClick={() => onSetStatus(host, !host.is_active)}
                      >
                        {busyLabel(host, "status")
                          ? "Saving…"
                          : host.is_active
                            ? "Deactivate"
                            : "Reactivate"}
                      </button>
                    )}
                    {onRemove && (
                      <button
                        className="row-action is-danger"
                        type="button"
                        disabled={pendingHostId === host.id}
                        aria-label={`Remove host ${host.hostname}`}
                        onClick={() => onRemove(host)}
                      >
                        {busyLabel(host, "remove") ? "Removing…" : "Remove host"}
                      </button>
                    )}
                  </div>
                </td>
              )}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export default App;
