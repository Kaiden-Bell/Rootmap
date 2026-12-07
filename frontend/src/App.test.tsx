import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ComponentProps } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import App, { HostTable, ServiceTable } from "./App";

const originalClipboardDescriptor = Object.getOwnPropertyDescriptor(navigator, "clipboard");

afterEach(() => {
  cleanup();
  window.localStorage.removeItem("rootmap-theme");
  if (originalClipboardDescriptor) {
    Object.defineProperty(navigator, "clipboard", originalClipboardDescriptor);
  } else {
    Reflect.deleteProperty(navigator, "clipboard");
  }
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

type Host = ComponentProps<typeof HostTable>["hosts"][number];
type Service = ComponentProps<typeof ServiceTable>["services"][number];
type HostActionOption = "edit" | "install" | "provision-token" | "collect" | "status" | "remove";

async function chooseHostAction(
  user: ReturnType<typeof userEvent.setup>,
  hostname: string,
  action: HostActionOption,
) {
  await user.selectOptions(
    screen.getByRole("combobox", { name: `Host actions for ${hostname}` }),
    action,
  );
}

const webHost: Host = {
  id: 1,
  hostname: "web-01",
  ip: "10.0.0.5",
  operating_system: "Ubuntu",
  os_release: "20.04",
  subnet_mask: 24,
  is_active: true,
  ssh_port: 22,
  connection_status: "online",
  ssh_username: "root",
  has_token: false,
};

const sshKey = {
  public_key: "ssh-ed25519 AAAAtest rootmap-head",
  path: "/root/.config/rootmap/id_ed25519",
};

const dependency = {
  target_host_id: 2,
  target_is_discovered: false,
  target_as_written: "10.0.0.6",
  kind: "database",
  protocol: "postgresql",
  observed: true,
  configured: true,
  last_seen_at: "2026-12-05T10:00:00Z",
};

const webAppService: Service = {
  service_id: 10,
  service_name: "web_app",
  service_type: "systemd",
  service_port: 8000,
  bind_address: "0.0.0.0",
  process_name: "gunicorn",
  host_id: 1,
  host: "web-01",
  last_seen_at: "2026-12-05T10:00:00Z",
  dependencies: [
    {
      ...dependency,
      dependency_id: 1,
      target_service_id: 20,
      target_service: "postgresql",
      target_host: "db-02",
      target_port: 5432,
    },
    {
      ...dependency,
      dependency_id: 2,
      target_service_id: null,
      target_service: null,
      target_host_id: null,
      target_host: null,
      target_as_written: "queue.internal",
      target_port: 5672,
      kind: "upstream",
      protocol: "amqp",
      observed: false,
    },
    {
      ...dependency,
      dependency_id: 3,
      target_service_id: 30,
      target_service: "redis",
      target_host_id: 3,
      target_host: "10.0.0.99",
      target_is_discovered: true,
      target_port: 6379,
      kind: "network",
      configured: false,
    },
  ],
};

const postgresService: Service = {
  ...webAppService,
  service_id: 20,
  service_name: "postgresql",
  service_type: "listener",
  service_port: 5432,
  process_name: "postgres",
  host_id: 2,
  host: "db-02",
  dependencies: [],
};

// The Hosts page loads services right after the host list
const servicesResponse = { ok: true, json: async () => [] };

const unknownHostKey = {
  status: "unknown",
  key_type: "ssh-ed25519",
  fingerprint: "SHA256:test",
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
  it("combines host details and shows reachability as Yes or No", () => {
    render(<HostTable hosts={[webHost, dbHost]} />);

    expect(screen.getAllByRole("columnheader").map((header) => header.textContent)).toEqual([
      "ID",
      "Hostname",
      "IP/Subnet",
      "Operating system",
      "Reachable",
      "Active",
      "SSH username",
      "SSH port",
    ]);
    expect(screen.getByText("web-01")).toBeTruthy();
    expect(screen.getByText("db-01")).toBeTruthy();
    expect(screen.getByText("10.0.0.5/24")).toBeTruthy();
    expect(screen.getByText("10.0.0.6/—")).toBeTruthy();
    expect(screen.getAllByText("Ubuntu 20.04")).toHaveLength(2);
    expect(screen.getByRole("status", { name: "Yes" }).className).toContain("is-online");
    expect(screen.getByRole("status", { name: "No" }).className).toContain("is-offline");
    expect(screen.queryByRole("columnheader", { name: "Monitoring" })).toBeNull();
    expect(screen.queryByRole("columnheader", { name: "OS release" })).toBeNull();
    expect(screen.queryByRole("columnheader", { name: "Subnet mask" })).toBeNull();
    expect(screen.queryByText("Enabled")).toBeNull();
    expect(screen.queryByText("Disabled")).toBeNull();
  });

  it("treats unknown reachability as No", () => {
    render(<HostTable hosts={[{ ...webHost, connection_status: "unknown" }]} />);

    expect(screen.getByRole("status", { name: "No" }).className).toContain("is-offline");
  });

  it("renders host actions in the action column", () => {
    render(<HostTable hosts={[webHost]} onEdit={vi.fn()} onRemove={vi.fn()} />);

    expect(screen.getByRole("columnheader", { name: "Actions" })).toBeTruthy();
    const actions = screen.getByRole("combobox", { name: "Host actions for web-01" });
    expect(actions).toBeTruthy();
    expect(actions.querySelector('option[value=""]')?.hasAttribute("hidden")).toBe(true);
    expect(screen.queryByRole("columnheader", { name: "Monitoring" })).toBeNull();
  });

  it("dispatches host operations from the action chip", async () => {
    const user = userEvent.setup();
    const provisionedHost = { ...webHost, has_token: true };
    const onEdit = vi.fn();
    const onRemove = vi.fn();
    const onSetStatus = vi.fn();
    const onProvisionToken = vi.fn();
    const onCollect = vi.fn();
    const onInstall = vi.fn();
    render(
      <HostTable
        hosts={[provisionedHost]}
        onEdit={onEdit}
        onRemove={onRemove}
        onSetStatus={onSetStatus}
        onProvisionToken={onProvisionToken}
        onCollect={onCollect}
        onInstall={onInstall}
      />,
    );

    await chooseHostAction(user, "web-01", "edit");
    await chooseHostAction(user, "web-01", "install");
    await chooseHostAction(user, "web-01", "provision-token");
    await chooseHostAction(user, "web-01", "collect");
    await chooseHostAction(user, "web-01", "status");
    await chooseHostAction(user, "web-01", "remove");

    expect(onEdit).toHaveBeenCalledWith(provisionedHost);
    expect(onProvisionToken).toHaveBeenCalledWith(provisionedHost);
    expect(onInstall).toHaveBeenCalledWith(provisionedHost);
    expect(onCollect).toHaveBeenCalledWith(provisionedHost);
    expect(onSetStatus).toHaveBeenCalledWith(provisionedHost, false);
    expect(onRemove).toHaveBeenCalledWith(provisionedHost);
  });
});

describe("ServiceTable", () => {
  it("lists every service with its dependency count", () => {
    render(<ServiceTable services={[webAppService, postgresService]} />);

    expect(
      screen.getAllByRole("columnheader").map((header) => header.textContent),
    ).toEqual([
      "Host", "Service", "Type", "Port", "Bind address", "Process", "Dependencies", "Last seen",
    ]);
    const webRow = screen.getByRole("button", { name: "web_app" }).closest("tr")!;
    expect(webRow.textContent).toContain("web-01");
    expect(webRow.textContent).toContain("gunicorn");
    expect(webRow.children[6].textContent).toBe("3");
    const dbRow = screen.getByRole("button", { name: "postgresql" }).closest("tr")!;
    expect(dbRow.children[6].textContent).toBe("0");
    expect(screen.queryByRole("tooltip")).toBeNull();
  });

  it("shows where each dependency runs when hovering a service name", async () => {
    const user = userEvent.setup();
    render(<ServiceTable services={[webAppService, postgresService]} />);

    const webApp = screen.getByRole("button", { name: "web_app" });
    await user.hover(webApp);

    const tooltip = screen.getByRole("tooltip");
    expect(webApp.getAttribute("aria-describedby")).toBe(tooltip.id);
    expect(tooltip.textContent).toContain("web_app depends on");
    const items = Array.from(tooltip.querySelectorAll("li")).map((item) => [
      item.querySelector(".dependency-target")?.textContent,
      item.querySelector(".dependency-meta")?.textContent,
    ]);
    expect(items).toEqual([
      ["postgresql — db-02:5432", "database · configured and observed"],
      ["amqp — queue.internal:5672", "upstream · configured · unresolved"],
      ["redis — 10.0.0.99:6379", "network · observed · host not enrolled"],
    ]);

    await user.unhover(webApp);
    expect(screen.queryByRole("tooltip")).toBeNull();

    await user.hover(screen.getByRole("button", { name: "postgresql" }));
    expect(screen.getByRole("tooltip").textContent).toContain("No dependencies recorded.");
  });

  it("opens the dependencies on keyboard focus and closes them with Escape", async () => {
    const user = userEvent.setup();
    render(<ServiceTable services={[webAppService]} />);

    await user.tab();
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "web_app" }));
    expect(screen.getByRole("tooltip").textContent).toContain("postgresql — db-02:5432");

    await user.keyboard("{Escape}");
    expect(screen.queryByRole("tooltip")).toBeNull();
  });
});

describe("host management", () => {
  async function signIn(
    user: ReturnType<typeof userEvent.setup>,
    dashboardServices: Service[] = [],
  ) {
    expect(screen.getByRole("heading", { name: "Sign in" })).toBeTruthy();
    expect(screen.queryByText(/Sign in to review your infrastructure/i)).toBeNull();
    expect(screen.queryByText(/infrastructure data stays on this device/i)).toBeNull();
    expect(screen.queryByText("Discover. Understand. Simplify.")).toBeNull();
    expect(screen.queryByText(/local head node/i)).toBeNull();
    expect(screen.queryByText("Locally hosted · Evidence backed")).toBeNull();
    await user.type(screen.getByLabelText("Username"), "admin");
    await user.type(screen.getByLabelText("Password"), "password");
    const fetchMock = globalThis.fetch;
    let dashboardServicesLoaded = false;
    vi.stubGlobal("fetch", (input: RequestInfo | URL, init?: RequestInit) => {
      if (!dashboardServicesLoaded && input === "/api/services") {
        dashboardServicesLoaded = true;
        return Promise.resolve(
          new Response(JSON.stringify(dashboardServices), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      return fetchMock(input, init);
    });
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

  it("returns to the dashboard after each login", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          username: "admin", must_change_password: false, access_token: "admin-session",
        }),
      })
      .mockResolvedValueOnce({ ok: true, json: async () => [] })
      .mockResolvedValueOnce(servicesResponse)
      .mockResolvedValueOnce({ ok: true, json: async () => ({ message: "Signed out." }) })
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          username: "admin", must_change_password: false, access_token: "admin-session",
        }),
      })
      .mockResolvedValueOnce({ ok: true, json: async () => [] });
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);

    await signIn(user);
    await user.click(screen.getByRole("button", { name: "Hosts" }));
    await screen.findByRole("heading", { name: "Hosts" });
    await user.click(screen.getByRole("button", { name: "Sign out" }));
    expect(await screen.findByRole("heading", { name: "Sign in" })).toBeTruthy();
    expect(fetchMock).toHaveBeenNthCalledWith(4, "/api/logout", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "Bearer admin-session" },
    });
    await signIn(user);
    expect(screen.getByRole("heading", { name: "Dashboard" })).toBeTruthy();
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
    let resolveRefresh!: (response: { ok: boolean; json: () => Promise<Host[]> }) => void;
    const pendingRefresh = new Promise<{ ok: boolean; json: () => Promise<Host[]> }>(
      (resolve) => { resolveRefresh = resolve; },
    );
    let resolveDelete!: (
      response: { ok: boolean; json: () => Promise<{ message: string }> },
    ) => void;
    const pendingDelete = new Promise<{
      ok: boolean;
      json: () => Promise<{ message: string }>;
    }>((resolve) => { resolveDelete = resolve; });
       const fetchMock = vi.fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          username: "admin", must_change_password: false, access_token: "admin-session",
        }),
      })
      .mockResolvedValueOnce({ ok: true, json: async () => [webHost] })
      .mockResolvedValueOnce(servicesResponse)
      .mockReturnValueOnce(pendingDelete)
      .mockReturnValueOnce(pendingRefresh);
    vi.stubGlobal("fetch", fetchMock);
    vi.stubGlobal("confirm", vi.fn(() => true));
    render(<App />);

    await openHosts(user);
    expect(fetchMock).toHaveBeenCalledTimes(3);
    await chooseHostAction(user, "web-01", "remove");
    expect(fetchMock.mock.calls[3][0]).toBe("/api/hosts/1");
    await user.click(screen.getByRole("button", { name: "Refresh hosts" }));
    expect(fetchMock.mock.calls[4][0]).toBe("/api/hosts");
    await act(async () => {
      resolveDelete({ ok: true, json: async () => ({ message: "Host removed." }) });
      await pendingDelete;
    });
    await screen.findByRole("button", { name: "Refresh hosts" });
    expect(screen.queryByText("web-01")).toBeNull();
    await act(async () => {
      resolveRefresh({ ok: true, json: async () => [webHost] });
      await pendingRefresh;
    });
    expect(screen.queryByText("web-01")).toBeNull();
  });

  it("checks reachability only when the user refreshes hosts", async () => {
    const user = userEvent.setup();
    const intervalSpy = vi.spyOn(window, "setInterval");
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          username: "admin", must_change_password: false, access_token: "admin-session",
        }),
      })
      .mockResolvedValueOnce({ ok: true, json: async () => [webHost] })
      .mockResolvedValueOnce(servicesResponse)
      .mockResolvedValueOnce({
        ok: true,
        json: async () => [{ ...webHost, connection_status: "offline" }],
      });
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);

    await openHosts(user);
    expect(await screen.findByRole("status", { name: "Yes" })).toBeTruthy();
    expect(intervalSpy.mock.calls.some(([, delay]) => delay === 30_000)).toBe(false);
    expect(fetchMock).toHaveBeenCalledTimes(3);

    await user.click(screen.getByRole("button", { name: "Refresh hosts" }));

    expect(fetchMock).toHaveBeenCalledTimes(4);
    expect(await screen.findByRole("status", { name: "No" })).toBeTruthy();
    expect(fetchMock.mock.calls[3][0]).toBe("/api/hosts");
  });

  it("shows dashboard summary data without redundant page metadata", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ username: "admin", must_change_password: false }),
      })
      .mockResolvedValueOnce({ ok: true, json: async () => [webHost, dbHost] });
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);

    await signIn(user, [webAppService]);

    expect(screen.queryByRole("button", { name: "Manage hosts" })).toBeNull();
    expect(await screen.findByText(new Date("2026-12-05T10:00:00Z").toLocaleDateString())).toBeTruthy();
    expect((await screen.findByText("Discovered services")).nextElementSibling?.textContent).toBe("1");
    expect(screen.getByText("Dependencies").nextElementSibling?.textContent).toBe("3");
    expect(screen.queryByText("Across monitored hosts")).toBeNull();
    expect(screen.getByText("Discovered services")).toBeTruthy();
    expect(screen.getByText("Dependencies")).toBeTruthy();
    expect(screen.getByText("Last collection")).toBeTruthy();
    expect(document.querySelector("p.eyebrow, p.muted")).toBeNull();
    expect(document.querySelector(".breadcrumb")).toBeNull();

    await user.click(screen.getByRole("button", { name: "Collections" }));
    expect(screen.getByRole("heading", { name: "Collections" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "New collection" })).toBeNull();
    expect(screen.getByRole("heading", { name: "Collection history" })).toBeTruthy();
    expect(document.querySelector("p.eyebrow, p.muted")).toBeNull();

    await user.click(screen.getByRole("button", { name: "Dependency Graph" }));
    expect(screen.getByRole("heading", { name: "Dependency Graph" })).toBeTruthy();
    expect(document.querySelector("p.eyebrow, p.muted")).toBeNull();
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
    expect(screen.queryByText(/theme is active/i)).toBeNull();
    expect(screen.queryByRole("heading", { name: "User management" })).toBeNull();
    expect(screen.queryByText("admin (you)")).toBeNull();
    expect(screen.getByRole("button", { name: "User management" })).toBeTruthy();

    await user.click(screen.getByRole("switch", { name: "Dark mode" }));
    expect(screen.getByRole("switch", { name: "Dark mode" }).getAttribute("aria-checked"))
      .toBe("true");
    expect(document.documentElement.dataset.theme).toBe("dark");
    expect(screen.queryByText(/theme is active/i)).toBeNull();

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

  it("loads running services with the session token on the Hosts page", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          username: "admin", must_change_password: false, access_token: "admin-session",
        }),
      })
      .mockResolvedValueOnce({ ok: true, json: async () => [webHost] })
      .mockResolvedValueOnce({ ok: true, json: async () => [webAppService, postgresService] })
      .mockResolvedValueOnce({ ok: true, json: async () => [postgresService] });
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);

    await openHosts(user);

    expect(await screen.findByRole("heading", { name: "Running services" })).toBeTruthy();
    expect(await screen.findByRole("button", { name: "web_app" })).toBeTruthy();
    expect(fetchMock).toHaveBeenNthCalledWith(3, "/api/services", {
      method: "GET",
      headers: { "Content-Type": "application/json", Authorization: "Bearer admin-session" },
    });

    await user.click(screen.getByRole("button", { name: "Refresh services" }));
    await screen.findByRole("button", { name: "postgresql" });
    expect(screen.queryByRole("button", { name: "web_app" })).toBeNull();
    expect(fetchMock).toHaveBeenCalledTimes(4);
  });

  it("shows why running services could not be loaded", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ username: "admin", must_change_password: false }),
      })
      .mockResolvedValueOnce({ ok: true, json: async () => [webHost] })
      .mockResolvedValueOnce({
        ok: false,
        status: 401,
        json: async () => ({ detail: "Your session is invalid or expired. Sign in again." }),
      });
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);

    await openHosts(user);

    expect(
      await screen.findByText("Your session is invalid or expired. Sign in again."),
    ).toBeTruthy();
    expect(screen.getByText("web-01")).toBeTruthy();
  });

  it("registers a host with the current API fields", async () => {
    const user = userEvent.setup();
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText },
    });
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ username: "admin", must_change_password: false }),
      })
      .mockResolvedValueOnce({ ok: true, json: async () => [] })
      .mockResolvedValueOnce(servicesResponse)
      .mockResolvedValueOnce({ ok: true, json: async () => webHost })
      .mockResolvedValueOnce({ ok: true, json: async () => sshKey })
      .mockResolvedValueOnce({ ok: true, json: async () => unknownHostKey });
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);

    await openHosts(user);
    await user.click(screen.getByRole("button", { name: "＋ Add host" }));
    await user.type(screen.getByLabelText("SSH User"), "root");
    await user.type(screen.getByLabelText("IP address"), "10.0.0.5");
    await user.click(screen.getByRole("button", { name: "Register host" }));

    expect(await screen.findByText("web-01")).toBeTruthy();
    expect(screen.getByRole("columnheader", { name: "ID" })).toBeTruthy();

    await chooseHostAction(user, "web-01", "install");
    const dialog = await screen.findByRole("dialog", { name: "Install web-01" });
    await screen.findByText(/ssh-ed25519 AAAAtest rootmap-head/);
    expect(dialog.textContent).toContain("Host ID 1");
    expect(dialog.textContent).toContain("ssh-ed25519 AAAAtest rootmap-head");
    await screen.findByText("SHA256:test");
    expect(dialog.textContent).toContain("ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub");
    expect(dialog.textContent).toContain("Expected Output: SHA256:test");
    expect(screen.getAllByRole("button", { name: /^Copy / })).toHaveLength(2);
    await user.click(screen.getByRole("button", { name: "Copy SSH key command" }));
    expect(writeText).toHaveBeenCalledWith(
      "mkdir -p ~/.ssh && echo 'ssh-ed25519 AAAAtest rootmap-head' >> ~/.ssh/authorized_keys",
    );
    expect(screen.getByText("SSH key command copied.")).toBeTruthy();

    expect(fetchMock).toHaveBeenCalledWith("/api/ssh-key", {
      method: "GET",
      headers: { "Content-Type": "application/json" },
    });
    expect(fetchMock).toHaveBeenCalledWith("/api/hosts", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        ssh_username: "root",
        ip: "10.0.0.5",
      }),
    });
  });

  it("trusts a host key from the install dialog", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          username: "admin", must_change_password: false, access_token: "admin-session",
        }),
      })
      .mockResolvedValueOnce({ ok: true, json: async () => [webHost] })
      .mockResolvedValueOnce(servicesResponse)
      .mockResolvedValueOnce({ ok: true, json: async () => sshKey })
      .mockResolvedValueOnce({ ok: true, json: async () => unknownHostKey })
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ ...unknownHostKey, status: "trusted" }),
      });
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);

    await openHosts(user);
    await screen.findByText("web-01");
    await chooseHostAction(user, "web-01", "install");
    await user.click(await screen.findByRole("button", { name: "Trust this host" }));

    expect(
      await screen.findByText("Host key trusted (ssh-ed25519 SHA256:test)."),
    ).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Trust this host" })).toBeNull();
    expect(fetchMock).toHaveBeenLastCalledWith("/api/hosts/1/host-key", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "Bearer admin-session" },
      body: JSON.stringify({ fingerprint: "SHA256:test" }),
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
      .mockResolvedValueOnce(servicesResponse)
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
    await chooseHostAction(user, "web-01", "remove");

    expect(confirmMock).toHaveBeenCalledWith(
      "Are you sure you want to delete web-01?\n\n" +
        "All stored data pertaining to this host will be permanently deleted, " +
        "including its scans, services, dependencies, evidence, and host tokens. " +
        "This action cannot be undone.",
    );
    expect(screen.getByText("web-01")).toBeTruthy();
    expect(fetchMock).toHaveBeenCalledTimes(3);

    await chooseHostAction(user, "web-01", "remove");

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
      .mockResolvedValueOnce({ ok: true, json: async () => [webHost, dbHost] });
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
    await user.selectOptions(screen.getByLabelText("Reachable"), "no");

    expect(screen.getByText("db-01")).toBeTruthy();
    expect(screen.queryByText("web-01")).toBeNull();
    expect(screen.getByRole("button", { name: "Download hosts as CSV" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Refresh hosts" })).toBeTruthy();
    expect(screen.queryByText("Export CSV")).toBeNull();
    expect(screen.queryByText("Refresh")).toBeNull();
    await user.click(screen.getByRole("button", { name: "Download hosts as CSV" }));

    const csv = await createObjectURL.mock.calls[0][0].text();
    expect(csv.split("\n")[0]).toMatch(/^"?ID"?,/);
    expect(csv).toContain("db-01");
    expect(csv).toContain('"10.0.0.6/—"');
    expect(csv).toContain('"Ubuntu 20.04"');
    expect(csv).toContain("No");
    expect(csv).not.toContain("OS release");
    expect(csv).not.toContain("Subnet mask");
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
      });
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);

    await openHosts(user);
    await user.type(screen.getByRole("searchbox", { name: "Search hosts" }), "web-01");

    expect(screen.getByText("web-01")).toBeTruthy();
    expect(screen.queryByText("db-01")).toBeNull();
  });

  it("edits a host and sends updated details to the API", async () => {
    const user = userEvent.setup();
    const updatedHost = { ...webHost, ip: "10.0.0.7", ssh_username: "deploy" };
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ username: "admin", must_change_password: false }),
      })
      .mockResolvedValueOnce({ ok: true, json: async () => [webHost] })
      .mockResolvedValueOnce(servicesResponse)
      .mockResolvedValueOnce({ ok: true, json: async () => updatedHost });
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);

    await openHosts(user);
    await screen.findByText("web-01");
    await chooseHostAction(user, "web-01", "edit");
    await user.clear(screen.getByLabelText("SSH User"));
    await user.type(screen.getByLabelText("SSH User"), "deploy");
    await user.clear(screen.getByLabelText("IP address"));
    await user.type(screen.getByLabelText("IP address"), "10.0.0.7");
    await user.click(screen.getByRole("button", { name: "Save changes" }));

    expect(await screen.findByText("10.0.0.7/24")).toBeTruthy();
    expect(screen.getByText("deploy")).toBeTruthy();
    expect(fetchMock).toHaveBeenLastCalledWith("/api/hosts/1", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        ssh_username: "deploy",
        ip: "10.0.0.7",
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
    await chooseHostAction(user, "web-01", "remove");

    expect(await screen.findByText("Host could not be removed.")).toBeTruthy();
    expect(screen.getByText("web-01")).toBeTruthy();
    expect(
      screen.getByRole("combobox", { name: "Host actions for web-01" }).hasAttribute("disabled"),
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
      .mockResolvedValueOnce(servicesResponse)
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
    await user.type(screen.getByLabelText("SSH User"), "root");
    await user.type(screen.getByLabelText("IP address"), "10.0.0.5");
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
      .mockResolvedValueOnce(servicesResponse)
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
    await user.type(screen.getByLabelText("SSH User"), "root");
    await user.type(screen.getByLabelText("IP address"), "10.0.0.5");
    await user.click(screen.getByRole("button", { name: "Register host" }));

    expect(await screen.findByText("Request failed (502).")).toBeTruthy();
  });

  it("provisions a token from the hosts table", async () => {
    const user = userEvent.setup();
    const provisionedHost = { ...webHost, has_token: true };
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ username: "admin", must_change_password: false }),
      })
      .mockResolvedValueOnce({ ok: true, json: async () => [webHost] })
      .mockResolvedValueOnce(servicesResponse)
      .mockResolvedValueOnce({ ok: true, json: async () => provisionedHost });
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);

    await openHosts(user);
    await screen.findByText("web-01");
    expect(
      screen.getByRole("option", { name: "Collect now" }).hasAttribute("disabled"),
    ).toBe(true);
    await chooseHostAction(user, "web-01", "provision-token");

    expect(await screen.findByText("Token installed on web-01")).toBeTruthy();
    expect(fetchMock).toHaveBeenLastCalledWith("/api/hosts/1/token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
    });
    expect(screen.getByRole("option", { name: "Rotate token" })).toBeTruthy();
    expect(
      screen.getByRole("option", { name: "Collect now" }).hasAttribute("disabled"),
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
      .mockResolvedValueOnce({
        ok: false,
        status: 400,
        json: async () => ({ detail: "SSH login as root@10.0.0.5 was rejected." }),
      });
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);

    await openHosts(user);
    await screen.findByText("web-01");
    await chooseHostAction(user, "web-01", "provision-token");

    expect(await screen.findByText("SSH login as root@10.0.0.5 was rejected.")).toBeTruthy();
    expect(screen.getByRole("option", { name: "Provision token" })).toBeTruthy();
  });

  it("collects from a provisioned host and reloads hosts and services", async () => {
    const user = userEvent.setup();
    const provisionedHost = { ...webHost, has_token: true };
    let collected = false;
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      if (url === "/api/login") {
        return {
          ok: true,
          json: async () => ({ username: "admin", must_change_password: false }),
        };
      }
      if (url === "/api/hosts") return { ok: true, json: async () => [provisionedHost] };
      if (url === "/api/hosts/1/collect" && init?.method === "POST") {
        collected = true;
        return {
          ok: true,
          json: async () => ({ scan_id: 12, message: "Report accepted (scan 12)." }),
        };
      }
      if (url === "/api/services") {
        return { ok: true, json: async () => (collected ? [webAppService] : []) };
      }
      throw new Error(`Unexpected request: ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);

    await openHosts(user);
    await screen.findByText("web-01");
    await waitFor(() => expect(screen.queryByText("Loading services…")).toBeNull());
    await chooseHostAction(user, "web-01", "collect");

    expect(await screen.findByText("Collected web-01 (scan 12).")).toBeTruthy();
    expect(await screen.findByRole("button", { name: "web_app" })).toBeTruthy();
    expect(fetchMock).toHaveBeenCalledWith("/api/hosts/1/collect", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
    });
    const requests = fetchMock.mock.calls.map(([url]) => url);
    expect(requests.filter((url) => url === "/api/hosts")).toHaveLength(2);
    expect(requests.filter((url) => url === "/api/services")).toHaveLength(2);
  });
});
