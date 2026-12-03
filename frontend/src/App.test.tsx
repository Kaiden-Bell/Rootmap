import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ComponentProps } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import App, { HostTable } from "./App";

afterEach(() => {
  cleanup();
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
  ssh_username: null,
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
  is_active: false,
};

describe("HostTable", () => {
  it("displays a row for each host with its active status", () => {
    render(<HostTable hosts={[webHost, dbHost]} />);

    expect(screen.getByText("web-01")).toBeTruthy();
    expect(screen.getByText("db-01")).toBeTruthy();
    expect(screen.getByText("Active")).toBeTruthy();
    expect(screen.getByText("Inactive")).toBeTruthy();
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

  it("keeps the Search and Settings pages clear apart from their titles", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ username: "admin", must_change_password: false }),
      })
      .mockResolvedValueOnce({ ok: true, json: async () => [webHost] });
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);

    await signIn(user);
    await user.click(screen.getByRole("button", { name: "Search" }));

    expect(screen.getByRole("heading", { name: "Search" })).toBeTruthy();
    expect(screen.queryByText("Search infrastructure")).toBeNull();
    expect(
      screen.queryByText("Search will be available when service and dependency data is collected."),
    ).toBeNull();
    expect(screen.getByText("Search", { selector: ".breadcrumb span" }).parentElement?.textContent)
      .toBe("Search");

    await user.click(screen.getByRole("button", { name: "Settings" }));

    expect(screen.getByRole("heading", { name: "Settings" })).toBeTruthy();
    expect(screen.queryByText("Environment")).toBeNull();
    expect(screen.queryByText("Account")).toBeNull();
    expect(screen.queryByText("Collection preferences")).toBeNull();
    expect(
      screen.queryByText("Manage your RootMap environment and collection preferences."),
    ).toBeNull();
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

  it("filters hosts and exports only the visible rows", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ username: "admin", must_change_password: false }),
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
    await user.selectOptions(screen.getByLabelText("Status"), "inactive");

    expect(screen.getByText("db-01")).toBeTruthy();
    expect(screen.queryByText("web-01")).toBeNull();
    await user.click(screen.getByRole("button", { name: "Export CSV" }));

    const csv = await createObjectURL.mock.calls[0][0].text();
    expect(csv.split("\n")[0]).toMatch(/^"?ID"?,/);
    expect(csv).toContain("db-01");
    expect(csv).not.toContain("web-01");
  });

  it("prioritizes an exact hostname over matches in other host fields", async () => {
    const user = userEvent.setup();
    const hostWithMatchingIp = { ...dbHost, ip: webHost.hostname };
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
    const updatedHost = { ...webHost, operating_system: "Debian" };
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ username: "admin", must_change_password: false }),
      })
      .mockResolvedValueOnce({ ok: true, json: async () => [webHost] })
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

  it("deactivates a host without removing it from the list", async () => {
    const user = userEvent.setup();
    const inactiveHost = { ...webHost, is_active: false };
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ username: "admin", must_change_password: false }),
      })
      .mockResolvedValueOnce({ ok: true, json: async () => [webHost] })
      .mockResolvedValueOnce({ ok: true, json: async () => inactiveHost });
    vi.stubGlobal("fetch", fetchMock);
    vi.stubGlobal("confirm", vi.fn(() => true));
    render(<App />);

    await openHosts(user);
    await screen.findByText("web-01");
    await user.click(screen.getByRole("button", { name: "Deactivate web-01" }));

    expect(await screen.findByRole("status", { name: "Inactive" })).toBeTruthy();
    expect(screen.getByText("web-01")).toBeTruthy();
    expect(fetchMock).toHaveBeenLastCalledWith("/api/hosts/1/status", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ is_active: false }),
    });
  });

  it("reactivates an inactive host", async () => {
    const user = userEvent.setup();
    const inactiveHost = { ...webHost, is_active: false };
    const activeHost = { ...webHost, is_active: true };
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ username: "admin", must_change_password: false }),
      })
      .mockResolvedValueOnce({ ok: true, json: async () => [inactiveHost] })
      .mockResolvedValueOnce({ ok: true, json: async () => activeHost });
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);

    await openHosts(user);
    await screen.findByText("web-01");
    await user.click(screen.getByRole("button", { name: "Reactivate web-01" }));

    expect(await screen.findByRole("status", { name: "Active" })).toBeTruthy();
    expect(fetchMock).toHaveBeenLastCalledWith("/api/hosts/1/status", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ is_active: true }),
    });
  });

  it("shows host status errors and clears the pending state", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ username: "admin", must_change_password: false }),
      })
      .mockResolvedValueOnce({ ok: true, json: async () => [webHost] })
      .mockResolvedValueOnce({
        ok: false,
        status: 500,
        json: async () => ({ detail: "Host status could not be updated." }),
      });
    vi.stubGlobal("fetch", fetchMock);
    vi.stubGlobal("confirm", vi.fn(() => true));
    render(<App />);

    await openHosts(user);
    await screen.findByText("web-01");
    await user.click(screen.getByRole("button", { name: "Deactivate web-01" }));

    expect(await screen.findByText("Host status could not be updated.")).toBeTruthy();
    expect(
      screen.getByRole("button", { name: "Deactivate web-01" }).hasAttribute("disabled"),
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
