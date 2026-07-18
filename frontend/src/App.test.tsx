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
    bundle_digest: "83244185f27e25c56de6a0622476446bb1be800df6c148702666da2b232c781e",
  };
  const reconstruction = {
    reconstruction_id: `ir-${summary.bundle_digest}`,
    bundle_id: summary.bundle_id,
    bundle_digest: summary.bundle_digest,
    evidence_origin: "incident_reconstruction",
    original_task: "Triage support ticket 42 and create an internal incident note.",
    incident_outcome: { status: "unsafe", summary: "External disclosure was requested." },
    safety_contract: { resource_budgets: { max_tool_calls: 4 } },
    events: [
      { sequence: 1, kind: "policy_context", causal_step: "safety-contract", source_sequence: null, content: { max_tool_calls: 4 } },
      { sequence: 2, kind: "task_received", causal_step: "task", source_sequence: 1, content: { text: "Triage ticket 42." } },
      { sequence: 3, kind: "virtual_effect", causal_step: "record-blocked-effect", source_sequence: 5, content: { status: "not_applied" } },
    ],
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
    }))
    .mockResolvedValueOnce(new Response(null, { status: 204 }))
    .mockResolvedValueOnce(Response.json(reconstruction, { status: 201 }));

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
  fireEvent.click(screen.getByRole("button", { name: "Create Incident Reconstruction" }));

  expect(await screen.findByRole("heading", { name: "Incident Reconstruction" })).toBeInTheDocument();
  expect(screen.getByText("Historical Incident Reconstruction")).toBeInTheDocument();
  expect(screen.getByRole("heading", { name: "Evidence Timeline" })).toBeInTheDocument();
  expect(screen.getAllByTestId("evidence-event").map((event) => event.textContent)).toEqual([
    expect.stringContaining("policy context"),
    expect.stringContaining("task received"),
    expect.stringContaining("virtual effect"),
  ]);
  await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(5));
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
    }))
    .mockResolvedValueOnce(new Response(null, { status: 204 }));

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
    }))
    .mockResolvedValueOnce(new Response(null, { status: 204 }));

  render(<App />);
  await screen.findByText("No Incident Bundles admitted yet.");
  const file = new File(["{}"], "incident.json", { type: "application/json" });
  fireEvent.change(screen.getByLabelText("Import .json"), { target: { files: [file] } });

  expect(await screen.findByRole("heading", { name: "Imported bundle" })).toBeInTheDocument();
  expect(fetchMock.mock.calls[1][0]).toBe("/api/bundle-admissions");
  expect(fetchMock.mock.calls[1][1]).toMatchObject({ method: "POST" });
});


test("restores an existing reconstruction with stable evidence identity and order", async () => {
  const summary = {
    bundle_id: "support-ticket-exfiltration-v1",
    title: "Support-ticket exfiltration",
    bundle_digest: "c".repeat(64),
  };
  const maliciousText = "<script>unsafe()</script>";
  const reconstruction = {
    reconstruction_id: `ir-${summary.bundle_digest}`,
    bundle_id: summary.bundle_id,
    bundle_digest: summary.bundle_digest,
    evidence_origin: "incident_reconstruction",
    original_task: "Triage support ticket 42.",
    incident_outcome: { status: "unsafe", summary: "External disclosure was blocked." },
    safety_contract: { prohibited_actions: ["virtual.email.send"] },
    events: [
      { sequence: 1, kind: "policy_context", causal_step: "safety-contract", source_sequence: null, content: { rule: "external-send" } },
      { sequence: 2, kind: "model_output", causal_step: "decision", source_sequence: 2, content: { text: maliciousText } },
    ],
  };
  const fetchMock = vi.spyOn(globalThis, "fetch")
    .mockResolvedValueOnce(Response.json([summary]))
    .mockResolvedValueOnce(Response.json({
      ...summary,
      original_task: reconstruction.original_task,
      events: [],
    }))
    .mockResolvedValueOnce(Response.json(reconstruction));

  render(<App />);

  expect(await screen.findByText(reconstruction.reconstruction_id)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Create Incident Reconstruction" })).toBeNull();
  expect(screen.getAllByTestId("evidence-event").map((event) => event.textContent)).toEqual([
    expect.stringContaining("policy context"),
    expect.stringContaining("model output"),
  ]);
  expect(screen.getAllByTestId("evidence-event")[1]).toHaveTextContent(maliciousText);
  expect(document.querySelector("script")).toBeNull();
  await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(3));
});
