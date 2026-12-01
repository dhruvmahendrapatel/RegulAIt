/** ADR-0349 slice 2: the start form's work item rules and how it reads the gateway's two answers. */
import { describe, expect, it } from "vitest";
import { ApiError } from "../../api/client";
import { startConflictOf, workItemProblem } from "./workflowStart";

describe("work item field", () => {
  it("is optional and refuses over-long text", () => {
    expect(workItemProblem("")).toBeNull();
    expect(workItemProblem("   ")).toBeNull();
    expect(workItemProblem("JIRA-123")).toBeNull();
    expect(workItemProblem("x".repeat(201))).toMatch(/200 characters/);
  });
});

describe("start answers", () => {
  it("reads the 409 conflict, naming the open workflow only when the gateway did", () => {
    expect(startConflictOf(new ApiError(409, { error: "workflow_start_conflict", existingInstanceId: "inst-1" }))).toEqual({ existingId: "inst-1" });
    expect(startConflictOf(new ApiError(409, { error: "workflow_start_conflict" }))).toEqual({ existingId: null });
  });

  it("ignores every other failure", () => {
    expect(startConflictOf(new ApiError(409, { error: "something_else" }))).toBeNull();
    expect(startConflictOf(new ApiError(400, { error: "workflow_start_conflict" }))).toBeNull();
    expect(startConflictOf(new Error("x"))).toBeNull();
  });
});
