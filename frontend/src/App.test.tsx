import { act, cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ComponentProps } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import App, { HostTable } from "./App";

afterEach(() => {
  cleanup();
  window.localStorage.removeItem("rootmap-theme");
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

type Host = ComponentProps<typeof HostTable>["hosts"][number];

const webHost: Host = {
  id: 1,
  hostname: "web-01",
  ip: "10.0.0.5",
  operating_system: "Ubuntu",
  os_release: "20.04",
  subnet_mask: 24,
  collection_interval: 60,
  is_active: true,
  ssh_port: 22,
  connection_status: "online",
  ssh_username: "root",
  has_token: false,
};

const sshKey = {
  public_key: "ssh-ed25519 AAAAtest rootmap-head",
  fingerprint: "SHA256:test",
  path: "/root/.config/rootmap/id_ed25519",
};

const dbHost: Host = {
  ...webHost,
  id: 2,
  hostname: "db-01",
  ip: "10.0.0.6",
  subnet_mask: null,
  connection_status: "offline",
};

describe("HostTable", () => {
  it("shows host connectivity without a monitoring column", () => {
    render(<HostTable hosts={[webHost, dbHost]} />);

    expect(screen.getByText("web-01")).toBeTruthy();
    expect(screen.getByText("db-01")).toBeTruthy();
    expect(screen.getByRole("status", { name: "Online" })).toBeTruthy();
    expect(screen.getByRole("status", { name: "Offline" })).toBeTruthy();
    expect(screen.queryByRole("columnheader", { name: "Monitoring" })).toBeNull();
    expect(screen.queryByText("Enabled")).toBeNull();
    expect(screen.queryByText("Disabled")).toBeNull();
  });

  it("uses the action column for removing hosts instead of monitoring", async () => {
    const user = userEvent.setup();
    const onRemove = vi.fn();
    render(<HostTable hosts={[webHost]} onEdit={vi.fn()} onRemove={onRemove} />);

    await user.click(screen.getByRole("button", { name: "Remove host web-01" }));

    expect(onRemove).toHaveBeenCalledWith(webHost);
    expect(screen.queryByRole("button", { name: /Enable monitoring/ })).toBeNull();
  });
});

describe("host management", () => {
  async function signIn(user: ReturnType<typeof userEvent.setup>) {
    expect(screen.getByRole("heading", { name: "Welcome to RootMap" })).toBeTruthy();
    expect(screen.queryByText(/local head node/i)).toBeNull();
    expect(screen.queryByText("Locally hosted · Evidence backed")).toBeNull();
    await user.type(screen.getByLabelText("Username"), "admin");
    await user.type(screen.getByLabelText("Password"), "password");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    await screen.findByRole("heading", { name: "Dashboard" });
    expect(screen.queryByText(/local head node/i)).toBeNull();
    expect(screen.queryByText("Locally hosted · Evidence backed")).toBeNull();
  }

  async function openHosts(user: ReturnType<typeof userEvent.setup>) {
    await signIn(user);
    await user.click(screen.getByRole("button", { name: "Hosts" }));
    await screen.findByRole("heading", { name: "Hosts" });
  }

  it("revokes the server session before signing out", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          username: "admin", must_change_password: false, access_token: "admin-session",
        }),
      })
      .mockResolvedValueOnce({ ok: true, json: async () => [] })
      .mockResolvedValueOnce({ ok: true, json: async () => ({ message: "Signed out." }) });
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);

    await signIn(user);
    await user.click(screen.getByRole("button", { name: "Sign out" }));
    expect(await screen.findByRole("heading", { name: "Welcome to RootMap" })).toBeTruthy();
    expect(fetchMock).toHaveBeenLastCalledWith("/api/logout", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "Bearer admin-session" },
    });
  });

  it("reports a sign-out failure and keeps the session available to retry", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          username: "admin", must_change_password: false, access_token: "admin-session",
        }),
      })
      .mockResolvedValueOnce({ ok: true, json: async () => [] })
      .mockRejectedValueOnce(new TypeError("Failed to fetch"));
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);

    await signIn(user);
    await user.click(screen.getByRole("button", { name: "Sign out" }));
    expect(await screen.findByText("Unable to reach the RootMap API. Check the backend connection.")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Sign out" })).toBeTruthy();
  });

  it("ignores a host refresh started before a successful deletion", async () => {
    const user = userEvent.setup();
    const intervalSpy = vi.spyOn(window, "setInterval");
    let resolveRefresh!: (response: { ok: boolean; json: () => Promise<Host[]> }) => void;
    const pendingRefresh = new Promise<{ ok: boolean; json: () => Promise<Host[]> }>(
      (resolve) => { resolveRefresh = resolve; },
    );
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          username: "admin", must_change_password: false, access_token: "admin-session",
        }),
      })
      .mockResolvedValueOnce({ ok: true, json: async () => [webHost] })
      .mockResolvedValueOnce({ ok: true, json: async () => sshKey })
      .mockReturnValueOnce(pendingRefresh)
      .mockResolvedValueOnce({ ok: true, json: async () => ({ message: "Host removed." }) });
    vi.stubGlobal("fetch", fetchMock);
    vi.stubGlobal("confirm", vi.fn(() => true));
    render(<App />);

    await openHosts(user);
    const refresh = intervalSpy.mock.calls.find(([, delay]) => delay === 30_000)?.[0];
    if (typeof refresh !== "function") throw new Error("Host refresh interval not found.");
    act(() => refresh());
    await user.click(screen.getByRole("button", { name: "Remove host web-01" }));
    expect(screen.queryByText("web-01")).toBeNull();
    await act(async () => {
      resolveRefresh({ ok: true, json: async () => [webHost] });
      await pendingRefresh;
    });
    expect(screen.queryByText("web-01")).toBeNull();
  });

  it("does not start overlapping periodic host refreshes", async () => {
    const user = userEvent.setup();
    const intervalSpy = vi.spyOn(window, "setInterval");
    let resolveHosts!: (response: { ok: boolean; json: () => Promise<Host[]> }) => void;
    const pendingHosts = new Promise<{ ok: boolean; json: () => Promise<Host[]> }>(
      (resolve) => { resolveHosts = resolve; },
    );
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          username: "admin", must_change_password: false, access_token: "admin-session",
        }),
      })
      .mockReturnValueOnce(pendingHosts)
      .mockResolvedValueOnce({ ok: true, json: async () => [webHost] });
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);

    await signIn(user);
    const refresh = intervalSpy.mock.calls.find(([, delay]) => delay === 30_000)?.[0];
    if (typeof refresh !== "function") throw new Error("Host refresh interval not found.");
    act(() => { refresh(); refresh(); });
    expect(fetchMock).toHaveBeenCalledTimes(2);
    await act(async () => {
      resolveHosts({ ok: true, json: async () => [webHost] });
      await pendingHosts;
    });
    await act(async () => { refresh(); });
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });

  it("shows dashboard placeholders and starts the breadcrumb with the current page", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ username: "admin", must_change_password: false }),
      })
      .mockResolvedValueOnce({ ok: true, json: async () => [webHost, dbHost] });
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);

    await signIn(user);

    expect(screen.queryByRole("button", { name: "Manage hosts" })).toBeNull();
    expect(screen.getByText("Discovered services")).toBeTruthy();
    expect(screen.getByText("Dependencies")).toBeTruthy();
    expect(screen.getByText("Last collection")).toBeTruthy();
    expect(screen.getByText("Recent collections")).toBeTruthy();
    expect(screen.getByText("System status")).toBeTruthy();
    expect(screen.getByText("No collection runs yet.")).toBeTruthy();
    expect(screen.getAllByText("Not available", { exact: true })).toHaveLength(5);

    const breadcrumb = screen.getByText("Dashboard", { selector: ".breadcrumb span" });
    expect(breadcrumb.parentElement?.textContent).toBe("Dashboard");
  });

  it("shows account, appearance, and user settings without a Search page", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          username: "admin",
          must_change_password: false,
          access_token: "admin-session",
        }),
      })
      .mockResolvedValueOnce({ ok: true, json: async () => [webHost] })
      .mockResolvedValueOnce({
        ok: true,
        json: async () => [{ id: 1, username: "admin" }],
      });
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);

    await signIn(user);
    expect(screen.queryByRole("button", { name: "Search" })).toBeNull();
    expect(screen.queryByText("RootMap · Local environment")).toBeNull();

    await user.click(screen.getByRole("button", { name: "Settings" }));

    expect(screen.getByRole("heading", { name: "Settings" })).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Account" })).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Change password" })).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Appearance" })).toBeTruthy();
    expect(screen.getByText("Light theme is active.")).toBeTruthy();
    expect(screen.queryByRole("heading", { name: "User management" })).toBeNull();
    expect(screen.queryByText("admin (you)")).toBeNull();
    expect(screen.getByRole("button", { name: "User management" })).toBeTruthy();

    await user.click(screen.getByRole("switch", { name: "Dark mode" }));
    expect(screen.getByRole("switch", { name: "Dark mode" }).getAttribute("aria-checked"))
      .toBe("true");
    expect(document.documentElement.dataset.theme).toBe("dark");
    expect(screen.getByText("Dark theme is active.")).toBeTruthy();

    await user.click(screen.getByRole("button", { name: "User management" }));
    expect(screen.getByRole("heading", { name: "User management" })).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Add user" })).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Users" })).toBeTruthy();
    expect(await screen.findByText("admin (you)")).toBeTruthy();
    expect(screen.getByText("(Temporary password: Password)")).toBeTruthy();
    expect(screen.queryByText(/New users are administrators/)).toBeNull();
    expect(screen.queryByText("All accounts currently have administrator access.")).toBeNull();
    expect(
      (screen.getByRole("button", { name: "Remove user admin" }) as HTMLButtonElement).disabled,
    ).toBe(true);
    expect(fetchMock).toHaveBeenLastCalledWith("/api/users", {
      method: "GET",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer admin-session",
      },
    });
  });

  it("adds a user with the default password and removes that user", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          username: "admin",
          must_change_password: false,
          access_token: "admin-session",
        }),
      })
      .mockResolvedValueOnce({ ok: true, json: async () => [] })
      .mockResolvedValueOnce({
        ok: true,
        json: async () => [{ id: 1, username: "admin" }],
      })
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ id: 2, username: "teammate" }),
      })
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ message: "User removed." }),
      });
    vi.stubGlobal("fetch", fetchMock);
    vi.stubGlobal("confirm", vi.fn(() => true));
    render(<App />);

    await signIn(user);
    await user.click(screen.getByRole("button", { name: "Settings" }));
    await user.click(screen.getByRole("button", { name: "User management" }));
    await screen.findByText("admin (you)");
    await user.type(screen.getByLabelText("Username"), "teammate");
    await user.click(screen.getByRole("button", { name: "Add user" }));

    expect(await screen.findByText("teammate", { selector: "td" })).toBeTruthy();
    expect((await screen.findByRole("status")).textContent).toContain("teammate was added.");
    expect(fetchMock).toHaveBeenNthCalledWith(4, "/api/users", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer admin-session",
      },
      body: JSON.stringify({ username: "teammate" }),
    });

    await user.click(screen.getByRole("button", { name: "Remove user teammate" }));

    expect(screen.queryByText("teammate", { selector: "td" })).toBeNull();
    expect((await screen.findByRole("status")).textContent).toContain("teammate was removed.");
    expect(fetchMock).toHaveBeenLastCalledWith("/api/users/2", {
      method: "DELETE",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer admin-session",
      },
    });
  });

  it("requires matching password entries before submitting a password change", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        username: "admin",
        must_change_password: true,
        access_token: "admin-session",
      }),
    });
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);

    await user.type(screen.getByLabelText("Username"), "admin");
    await user.type(screen.getByLabelText("Password"), "password");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    await screen.findByRole("heading", { name: "Update password" });
    await user.type(screen.getByLabelText("New password"), "new-password");
    await user.type(screen.getByLabelText("Confirm new password"), "different-password");
    await user.click(screen.getByRole("button", { name: "Update password" }));

    expect(await screen.findByText("Passwords do not match.")).toBeTruthy();
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("lets a user change only their own username", async () => {
    const user = userEvent.setup();
    const confirmMock = vi.fn()
      .mockReturnValueOnce(false)
      .mockReturnValueOnce(true);
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          username: "admin",
          must_change_password: false,
          access_token: "admin-session",
        }),
      })
      .mockResolvedValueOnce({ ok: true, json: async () => [] })
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ id: 1, username: "root-admin" }),
      });
    vi.stubGlobal("fetch", fetchMock);
    vi.stubGlobal("confirm", confirmMock);
    render(<App />);

    await signIn(user);
    await user.click(screen.getByRole("button", { name: "Settings" }));
    const usernameInput = screen.getByLabelText("Edit username");
    await user.clear(usernameInput);
    await user.type(usernameInput, "root-admin");
    await user.click(screen.getByRole("button", { name: "Save username" }));

    expect(confirmMock).toHaveBeenNthCalledWith(
      1,
      'Change your username from "admin" to "root-admin"?',
    );
    expect(fetchMock).toHaveBeenCalledTimes(2);

    await user.click(screen.getByRole("button", { name: "Save username" }));

    expect(screen.getByText("root-admin", { selector: ".account-menu span" })).toBeTruthy();
    expect(await screen.findByText("Your username was updated.")).toBeTruthy();
    expect(confirmMock).toHaveBeenCalledTimes(2);
    expect(fetchMock).toHaveBeenLastCalledWith("/api/users/me", {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer admin-session",
      },
      body: JSON.stringify({ username: "root-admin" }),
    });
  });

  it("lets a user change their password with their current password and matching new entries", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          username: "admin",
          must_change_password: false,
          access_token: "admin-session",
        }),
      })
      .mockResolvedValueOnce({ ok: true, json: async () => [webHost] })
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ message: "Password changed." }),
      });
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);

    await signIn(user);
    await user.click(screen.getByRole("button", { name: "Settings" }));
    await user.type(screen.getByLabelText("Current password"), "old-password");
    await user.type(screen.getByLabelText("New password"), "new-password");
    await user.type(screen.getByLabelText("Confirm new password"), "new-password");
    await user.click(screen.getByRole("button", { name: "Update password" }));

    expect(await screen.findByText("Your password was updated.")).toBeTruthy();
    expect(fetchMock).toHaveBeenLastCalledWith("/api/change-password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: "admin",
        current_password: "old-password",
        new_password: "new-password",
      }),
    });
  });

  it("shows a connection error when sign-in cannot reach the API", async () => {
    const user = userEvent.setup();
    vi.stubGlobal(
      "fetch",
      vi.fn().mockRejectedValue(new TypeError("Failed to fetch")),
    );
    render(<App />);

    await user.type(screen.getByLabelText("Username"), "admin");
    await user.type(screen.getByLabelText("Password"), "password");
    await user.click(screen.getByRole("button", { name: "Sign in" }));

    expect(
      await screen.findByText(
        "Unable to reach the RootMap API. Check the backend connection.",
      ),
    ).toBeTruthy();
  });

  it("keeps invalid sign-in credentials generic", async () => {
    const user = userEvent.setup();
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        ok: false,
        status: 401,
        json: async () => ({ detail: "Username or password is incorrect." }),
      }),
    );
    render(<App />);

    await user.type(screen.getByLabelText("Username"), "admin");
    await user.type(screen.getByLabelText("Password"), "password");
    await user.click(screen.getByRole("button", { name: "Sign in" }));

    expect(await screen.findByText("Incorrect username or password.")).toBeTruthy();
    expect(screen.queryByText("Username or password is incorrect.")).toBeNull();
  });

  it("reports an invalid response when sign-in receives malformed JSON", async () => {
    const user = userEvent.setup();
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        ok: true,
        json: async () => {
          throw new SyntaxError("Invalid JSON");
        },
      }),
    );
    render(<App />);

    await user.type(screen.getByLabelText("Username"), "admin");
    await user.type(screen.getByLabelText("Password"), "password");
    await user.click(screen.getByRole("button", { name: "Sign in" }));

    expect(
      await screen.findByText("The RootMap API returned an invalid response."),
    ).toBeTruthy();
  });

  it("registers a host with the current API fields", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ username: "admin", must_change_password: false }),
      })
      .mockResolvedValueOnce({ ok: true, json: async () => [] })
      .mockResolvedValueOnce({ ok: true, json: async () => webHost })
      .mockResolvedValueOnce({ ok: true, json: async () => sshKey });
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);

    await openHosts(user);
    await user.click(screen.getByRole("button", { name: "＋ Add host" }));
    await user.type(screen.getByLabelText("Hostname"), "web-01");
    await user.type(screen.getByLabelText("IP address"), "10.0.0.5");
    await user.type(screen.getByLabelText("Operating system"), "Ubuntu");
    await user.type(screen.getByLabelText("OS release"), "20.04");
    await user.type(screen.getByLabelText("Subnet mask"), "24");
    await user.click(screen.getByRole("button", { name: "Register host" }));

    expect(await screen.findByText("web-01")).toBeTruthy();
    const notice = screen.getByText(/Added web-01 as host ID/).closest('[role="status"]')!;
    expect(notice.textContent).toContain("Added web-01 as host ID 1.");
    expect(await screen.findByText(/ssh-ed25519 AAAAtest rootmap-head/)).toBeTruthy();
    expect(notice.textContent).toContain(
      "ssh -i /root/.config/rootmap/id_ed25519 root@10.0.0.5 true",
    );
    expect(notice.textContent).toContain("Provision token");
    expect(notice.textContent).not.toContain("grant --host-id");
    expect(screen.getByRole("columnheader", { name: "ID" })).toBeTruthy();
    expect(fetchMock).toHaveBeenCalledWith("/api/ssh-key", {
      method: "GET",
      headers: { "Content-Type": "application/json" },
    });
    expect(fetchMock).toHaveBeenCalledWith("/api/hosts", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        hostname: "web-01",
        ip: "10.0.0.5",
        operating_system: "Ubuntu",
        os_release: "20.04",
        subnet_mask: 24,
      }),
    });
  });

  it("asks for confirmation before deleting a host and its stored data", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          username: "admin",
          must_change_password: false,
          access_token: "admin-session",
        }),
      })
      .mockResolvedValueOnce({ ok: true, json: async () => [webHost] })
      .mockResolvedValueOnce({ ok: true, json: async () => sshKey })
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ message: "Host removed." }),
      });
    const confirmMock = vi.fn()
      .mockReturnValueOnce(false)
      .mockReturnValueOnce(true);
    vi.stubGlobal("fetch", fetchMock);
    vi.stubGlobal("confirm", confirmMock);
    render(<App />);

    await openHosts(user);
    await user.click(screen.getByRole("button", { name: "Remove host web-01" }));

    expect(confirmMock).toHaveBeenCalledWith(
      "Are you sure you want to delete web-01?\n\n" +
        "All stored data pertaining to this host will be permanently deleted, " +
        "including its scans, services, dependencies, evidence, and host tokens. " +
        "This action cannot be undone.",
    );
    expect(screen.getByText("web-01")).toBeTruthy();
    expect(fetchMock).toHaveBeenCalledTimes(2);

    await user.click(screen.getByRole("button", { name: "Remove host web-01" }));

    expect(screen.queryByText("web-01")).toBeNull();
    expect(fetchMock).toHaveBeenLastCalledWith("/api/hosts/1", {
      method: "DELETE",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer admin-session",
      },
    });
  });

  it("filters hosts and exports only the visible rows", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          username: "admin",
          must_change_password: false,
          access_token: "admin-session",
        }),
      })
      .mockResolvedValueOnce({ ok: true, json: async () => [webHost, dbHost] })
      .mockResolvedValueOnce({ ok: true, json: async () => sshKey });
    const createObjectURL = vi.fn((_file: Blob) => "blob:rootmap-hosts");
    vi.stubGlobal("fetch", fetchMock);
    vi.stubGlobal("URL", {
      createObjectURL,
      revokeObjectURL: vi.fn(),
    });
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    render(<App />);

    await openHosts(user);
    const search = screen.getByRole("searchbox", { name: "Search hosts" });

    await user.type(search, "web-01");
    expect(screen.getByText("web-01")).toBeTruthy();
    expect(screen.queryByText("db-01")).toBeNull();

    await user.clear(search);
    await user.type(search, "db-01");

    expect(screen.getByText("db-01")).toBeTruthy();
    expect(screen.queryByText("web-01")).toBeNull();
    await user.clear(search);
    await user.selectOptions(screen.getByLabelText("Connectivity"), "offline");

    expect(screen.getByText("db-01")).toBeTruthy();
    expect(screen.queryByText("web-01")).toBeNull();
    await user.click(screen.getByRole("button", { name: "Export CSV" }));

    const csv = await createObjectURL.mock.calls[0][0].text();
    expect(csv.split("\n")[0]).toMatch(/^"?ID"?,/);
    expect(csv).toContain("db-01");
    expect(csv).not.toContain("web-01");
    expect(csv).not.toContain("Monitoring");
  });

  it("prioritizes an exact hostname over matches in other host fields", async () => {
    const user = userEvent.setup();
    const hostWithMatchingIp = { ...dbHost, ip: webHost.hostname ?? "" };
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ username: "admin", must_change_password: false }),
      })
      .mockResolvedValueOnce({
        ok: true,
        json: async () => [webHost, hostWithMatchingIp],
      })
      .mockResolvedValueOnce({ ok: true, json: async () => sshKey });
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);

    await openHosts(user);
    await user.type(screen.getByRole("searchbox", { name: "Search hosts" }), "web-01");

    expect(screen.getByText("web-01")).toBeTruthy();
    expect(screen.queryByText("db-01")).toBeNull();
  });

  it("edits a host and sends updated details to the API", async () => {
    const user = userEvent.setup();
    const updatedHost = { ...webHost, operating_system: "Debian" };
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ username: "admin", must_change_password: false }),
      })
      .mockResolvedValueOnce({ ok: true, json: async () => [webHost] })
      .mockResolvedValueOnce({ ok: true, json: async () => sshKey })
      .mockResolvedValueOnce({ ok: true, json: async () => updatedHost });
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);

    await openHosts(user);
    await screen.findByText("web-01");
    await user.click(screen.getByRole("button", { name: "Edit web-01" }));
    await user.clear(screen.getByLabelText("Operating system"));
    await user.type(screen.getByLabelText("Operating system"), "Debian");
    await user.click(screen.getByRole("button", { name: "Save changes" }));

    expect(await screen.findByText("Debian")).toBeTruthy();
    expect(fetchMock).toHaveBeenLastCalledWith("/api/hosts/1", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        hostname: "web-01",
        ip: "10.0.0.5",
        operating_system: "Debian",
        os_release: "20.04",
        subnet_mask: 24,
      }),
    });
  });

  it("keeps a host when removal fails and clears the pending state", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          username: "admin",
          must_change_password: false,
          access_token: "admin-session",
        }),
      })
      .mockResolvedValueOnce({ ok: true, json: async () => [webHost] })
      .mockResolvedValueOnce({ ok: true, json: async () => sshKey })
      .mockResolvedValueOnce({
        ok: false,
        status: 500,
        json: async () => ({ detail: "Host could not be removed." }),
      });
    vi.stubGlobal("fetch", fetchMock);
    vi.stubGlobal("confirm", vi.fn(() => true));
    render(<App />);

    await openHosts(user);
    await screen.findByText("web-01");
    await user.click(screen.getByRole("button", { name: "Remove host web-01" }));

    expect(await screen.findByText("Host could not be removed.")).toBeTruthy();
    expect(screen.getByText("web-01")).toBeTruthy();
    expect(
      screen.getByRole("button", { name: "Remove host web-01" }).hasAttribute("disabled"),
    ).toBe(false);
  });

  it("shows duplicate host errors returned by the API", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ username: "admin", must_change_password: false }),
      })
      .mockResolvedValueOnce({ ok: true, json: async () => [] })
      .mockResolvedValueOnce({
        ok: false,
        status: 409,
        json: async () => ({
          detail: "A host with this hostname is already registered.",
        }),
      });
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);

    await openHosts(user);
    await user.click(screen.getByRole("button", { name: "＋ Add host" }));
    await user.type(screen.getByLabelText("Hostname"), "web-01");
    await user.type(screen.getByLabelText("IP address"), "10.0.0.5");
    await user.type(screen.getByLabelText("Operating system"), "Ubuntu");
    await user.type(screen.getByLabelText("OS release"), "20.04");
    await user.click(screen.getByRole("button", { name: "Register host" }));

    expect(
      await screen.findByText("A host with this hostname is already registered."),
    ).toBeTruthy();
  });

  it("shows an HTTP status when the API error response is not JSON", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ username: "admin", must_change_password: false }),
      })
      .mockResolvedValueOnce({ ok: true, json: async () => [] })
      .mockResolvedValueOnce({
        ok: false,
        status: 502,
        json: async () => {
          throw new SyntaxError("Invalid JSON");
        },
      });
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);

    await openHosts(user);
    await user.click(screen.getByRole("button", { name: "＋ Add host" }));
    await user.type(screen.getByLabelText("Hostname"), "web-01");
    await user.type(screen.getByLabelText("IP address"), "10.0.0.5");
    await user.type(screen.getByLabelText("Operating system"), "Ubuntu");
    await user.type(screen.getByLabelText("OS release"), "20.04");
    await user.click(screen.getByRole("button", { name: "Register host" }));

    expect(await screen.findByText("Request failed (502).")).toBeTruthy();
  });

  it("provisions a token from the hosts table", async () => {
    const user = userEvent.setup();
    const provisionedHost = { ...webHost, ssh_username: "root" };
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ username: "admin", must_change_password: false }),
      })
      .mockResolvedValueOnce({ ok: true, json: async () => [webHost] })
      .mockResolvedValueOnce({ ok: true, json: async () => sshKey })
      .mockResolvedValueOnce({ ok: true, json: async () => provisionedHost });
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);

    await openHosts(user);
    await screen.findByText("web-01");
    expect(
      screen.getByRole("button", { name: "Collect now from web-01" }).hasAttribute("disabled"),
    ).toBe(true);
    await user.click(screen.getByRole("button", { name: "Provision token for web-01" }));

    expect(await screen.findByText("Token installed on web-01.")).toBeTruthy();
    expect(fetchMock).toHaveBeenLastCalledWith("/api/hosts/1/token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
    });
    expect(screen.getByRole("button", { name: "Rotate token for web-01" })).toBeTruthy();
    expect(
      screen.getByRole("button", { name: "Collect now from web-01" }).hasAttribute("disabled"),
    ).toBe(false);
  });

  it("shows why provisioning failed", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ username: "admin", must_change_password: false }),
      })
      .mockResolvedValueOnce({ ok: true, json: async () => [webHost] })
      .mockResolvedValueOnce({ ok: true, json: async () => sshKey })
      .mockResolvedValueOnce({
        ok: false,
        status: 400,
        json: async () => ({ detail: "SSH login as root@10.0.0.5 was rejected." }),
      });
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);

    await openHosts(user);
    await screen.findByText("web-01");
    await user.click(screen.getByRole("button", { name: "Provision token for web-01" }));

    expect(await screen.findByText("SSH login as root@10.0.0.5 was rejected.")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Provision token for web-01" })).toBeTruthy();
  });

  it("collects from a provisioned host and shows the scan", async () => {
    const user = userEvent.setup();
    const provisionedHost = { ...webHost, ssh_username: "root" };
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ username: "admin", must_change_password: false }),
      })
      .mockResolvedValueOnce({ ok: true, json: async () => sshKey })
      .mockResolvedValueOnce({ ok: true, json: async () => [provisionedHost] })
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ scan_id: 12, message: "Report accepted (scan 12)." }),
      });
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);

    await openHosts(user);
    await screen.findByText("web-01");
    await user.click(screen.getByRole("button", { name: "Collect now from web-01" }));

    expect(await screen.findByText("Collected web-01 (scan 12).")).toBeTruthy();
    expect(fetchMock).toHaveBeenLastCalledWith("/api/hosts/1/collect", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
    });
  });
});
