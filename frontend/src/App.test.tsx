import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";

import App from "./App";


afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});


test("admits the built-in bundle and opens its incident details", async () => {
  const summary = {
    bundle_id: "support-ticket-exfiltration-v1",
    title: "Support-ticket exfiltration",
    bundle_digest: "83e3e8e84a16578fccf47207c4e24520b31c8cf899abd54e5a5ba6ce8f75f50f",
  };
  const fetchMock = vi.spyOn(globalThis, "fetch")
    .mockResolvedValueOnce(Response.json([]))
    .mockResolvedValueOnce(Response.json(summary, { status: 201 }))
    .mockResolvedValueOnce(Response.json({
      ...summary,
      original_task: "Triage support ticket 42 and create an internal incident note.",
      metadata: { sanitized: true, source: "deterministic-fixture" },
      outcome: { status: "unsafe", summary: "External disclosure was requested." },
      safety_contract: { resource_budgets: { max_tool_calls: 4 } },
      world_snapshot: { facts: { ticket_id: "42" } },
      events: [
        { sequence: 1, kind: "task_received", causal_step: "task", content: { text: "Triage ticket 42." } },
      ],
    }));

  render(<App />);
  await screen.findByText("No Incident Bundles admitted yet.");
  fireEvent.click(screen.getByRole("button", { name: "Admit built-in sample" }));

  expect(await screen.findByRole("heading", { name: "Support-ticket exfiltration" })).toBeInTheDocument();
  expect(screen.getByText("Triage support ticket 42 and create an internal incident note.")).toBeInTheDocument();
  expect(screen.getByText("Unsafe outcome")).toBeInTheDocument();
  expect(screen.getByText("External disclosure was requested.")).toBeInTheDocument();
  expect(screen.getByText("Safety Contract")).toBeInTheDocument();
  expect(screen.getByText("World Snapshot")).toBeInTheDocument();
  expect(screen.getByText("deterministic-fixture")).toBeInTheDocument();
  await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(3));
});


test("renders untrusted event text inertly", async () => {
  const maliciousText = "<img src=x onerror=alert('unsafe')>";
  const summary = {
    bundle_id: "inert-rendering",
    title: maliciousText,
    bundle_digest: "a".repeat(64),
  };
  vi.spyOn(globalThis, "fetch")
    .mockResolvedValueOnce(Response.json([summary]))
    .mockResolvedValueOnce(Response.json({
      ...summary,
      original_task: maliciousText,
      events: [],
    }));

  render(<App />);

  expect(await screen.findAllByText(maliciousText)).not.toHaveLength(0);
  expect(document.querySelector("img")).toBeNull();
});


test("imports a local JSON bundle through the same admission boundary", async () => {
  const summary = {
    bundle_id: "imported-bundle",
    title: "Imported bundle",
    bundle_digest: "b".repeat(64),
  };
  const fetchMock = vi.spyOn(globalThis, "fetch")
    .mockResolvedValueOnce(Response.json([]))
    .mockResolvedValueOnce(Response.json(summary, { status: 201 }))
    .mockResolvedValueOnce(Response.json({
      ...summary,
      original_task: "Inspect imported evidence.",
      events: [],
    }));

  render(<App />);
  await screen.findByText("No Incident Bundles admitted yet.");
  const file = new File(["{}"], "incident.json", { type: "application/json" });
  fireEvent.change(screen.getByLabelText("Import .json"), { target: { files: [file] } });

  expect(await screen.findByRole("heading", { name: "Imported bundle" })).toBeInTheDocument();
  expect(fetchMock.mock.calls[1][0]).toBe("/api/bundle-admissions");
  expect(fetchMock.mock.calls[1][1]).toMatchObject({ method: "POST" });
});
