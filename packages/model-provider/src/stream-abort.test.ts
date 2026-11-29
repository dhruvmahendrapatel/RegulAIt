/**
 * ADR-0352 (N-STREAM): when stream inspection blocks a window the gateway aborts the upstream provider call. Pinned
 * here for each streaming adapter: the caller's AbortSignal reaches the HTTP request (the upstream body is cancelled,
 * so the provider stops generating and billing), the adapter returns what arrived with `truncated` set instead of
 * throwing, tool calls are dropped, and usage is only what the provider had reported (a lower bound, never invented).
 */
import { describe, expect, it } from "vitest";
import { AnthropicProvider, CustomProvider, MockModelProvider, OpenAiProvider } from "./index.js";
import { collectStream } from "./ai-sdk-bridge.js";

type SdkModel = Parameters<typeof collectStream>[0];

/** An SSE body that emits `frames`, then stays open forever (a provider still generating). Records cancellation. */
function endlessSse(frames: string[]) {
  const state = { cancelled: false, requestSignal: undefined as AbortSignal | null | undefined };
  const enc = new TextEncoder();
  const fetchImpl: typeof fetch = async (_url, init) => {
    state.requestSignal = init?.signal;
    const body = new ReadableStream<Uint8Array>({
      start(c) {
        for (const f of frames) c.enqueue(enc.encode(f));
        // honour the request's own signal like a real socket does
        init?.signal?.addEventListener("abort", () => {
          state.cancelled = true;
          try {
            c.error(init.signal!.reason ?? new DOMException("aborted", "AbortError"));
          } catch {
            /* already closed */
          }
        });
      },
      cancel() {
        state.cancelled = true;
      },
    });
    return new Response(body, { status: 200, headers: { "content-type": "text/event-stream" } });
  };
  return { state, fetchImpl };
}

const anthropicFrames = [
  `event: message_start\ndata: {"type":"message_start","message":{"id":"msg_cut","type":"message","role":"assistant","model":"claude-opus-5","content":[],"stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":12,"output_tokens":1}}}\n\n`,
  `event: content_block_start\ndata: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}\n\n`,
  `event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hello "}}\n\n`,
  `event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"world"}}\n\n`,
];

describe("ADR-0352 N-STREAM: aborting the upstream call", () => {
  it("anthropic: the abort cancels the upstream request and returns the partial text with usage as reported", async () => {
    const { state, fetchImpl } = endlessSse(anthropicFrames);
    const provider = new AnthropicProvider({ apiKey: "k", fetchImpl });
    const ctl = new AbortController();
    const deltas: string[] = [];
    const result = await provider.dispatch({
      model: "claude-opus-5",
      input: "greet",
      signal: ctl.signal,
      onText: (d) => {
        deltas.push(d);
        if (deltas.length === 2) ctl.abort();
      },
    });
    expect(state.requestSignal?.aborted).toBe(true);
    expect(state.cancelled).toBe(true);
    expect(result.truncated).toEqual({ reason: "consumer_abort" });
    expect(result.outputText).toBe("Hello world");
    expect(result.stopReason).toBe("other");
    // message_start reported the input tokens; the output count is the provider's own running figure, not an estimate
    expect(result.usage).toMatchObject({ inputTokens: 12, outputTokens: 1 });
    expect(result.toolCalls).toBeUndefined();
    expect(result.providerMessageId).toBe("msg_cut");
  });

  it("anthropic: a stream that completes without an abort is not marked truncated", async () => {
    const frames = [
      ...anthropicFrames,
      `event: content_block_stop\ndata: {"type":"content_block_stop","index":0}\n\n`,
      `event: message_delta\ndata: {"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":5}}\n\n`,
      `event: message_stop\ndata: {"type":"message_stop"}\n\n`,
    ];
    const provider = new AnthropicProvider({
      apiKey: "k",
      fetchImpl: async () => new Response(frames.join(""), { status: 200, headers: { "content-type": "text/event-stream" } }),
    });
    const r = await provider.dispatch({ model: "claude-opus-5", input: "x", signal: new AbortController().signal, onText: () => {} });
    expect(r.truncated).toBeUndefined();
    expect(r.usage).toEqual({ inputTokens: 12, outputTokens: 5 });
  });

  it("openai chat: the abort cancels the upstream request and returns the partial text", async () => {
    const chunk = (content: string) =>
      `data: ${JSON.stringify({ id: "chatcmpl-cut", model: "gpt-x", choices: [{ index: 0, delta: { content } }] })}\n\n`;
    const { state, fetchImpl } = endlessSse([chunk("Hello "), chunk("world")]);
    // the chat-completions path (an OpenAI-dialect custom endpoint)
    const provider = new CustomProvider({ wireProtocol: "openai_chat", baseUrl: "https://llm.example.test/v1", apiKey: "k", fetchImpl });
    const ctl = new AbortController();
    const deltas: string[] = [];
    const result = await provider.dispatch({
      model: "gpt-4o",
      input: "greet",
      signal: ctl.signal,
      onText: (d) => {
        deltas.push(d);
        if (deltas.length === 2) ctl.abort();
      },
    });
    expect(state.requestSignal?.aborted).toBe(true);
    expect(state.cancelled).toBe(true);
    expect(result.truncated).toEqual({ reason: "consumer_abort" });
    expect(result.outputText).toBe("Hello world");
    // no usage chunk had arrived: reported as zero, flagged by `truncated`, never estimated
    expect(result.usage).toEqual({ inputTokens: 0, outputTokens: 0 });
  });

  it("openai responses: the abort cancels the upstream request and returns the partial text", async () => {
    const ev = (o: { type: string; [k: string]: unknown }) => `event: ${o.type}\ndata: ${JSON.stringify(o)}\n\n`;
    const { state, fetchImpl } = endlessSse([
      ev({ type: "response.created", response: { id: "resp_cut", status: "in_progress" } }),
      ev({ type: "response.output_text.delta", delta: "Hello " }),
      ev({ type: "response.output_text.delta", delta: "world" }),
    ]);
    const provider = new OpenAiProvider({ apiKey: "k", fetchImpl });
    const ctl = new AbortController();
    let n = 0;
    const result = await provider.dispatch({
      model: "gpt-5-pro",
      input: "greet",
      signal: ctl.signal,
      onText: () => {
        if (++n === 2) ctl.abort();
      },
    });
    expect(state.requestSignal?.aborted).toBe(true);
    expect(result.truncated).toEqual({ reason: "consumer_abort" });
    expect(result.outputText).toBe("Hello world");
    expect(result.providerMessageId).toBe("resp_cut");
  });

  it("ai-sdk collector: an aborted consumer signal returns what arrived instead of throwing", async () => {
    const ctl = new AbortController();
    const model = {
      specificationVersion: "v4",
      provider: "t",
      modelId: "m",
      doStream: async () => ({
        stream: new ReadableStream<never>({
          start(c) {
            c.enqueue({ type: "text-delta", id: "1", delta: "partial " } as never);
            c.enqueue({ type: "text-delta", id: "1", delta: "text" } as never);
            ctl.signal.addEventListener("abort", () => c.error(new DOMException("aborted", "AbortError")));
          },
        }),
      }),
    } as unknown as SdkModel;
    const seen: string[] = [];
    const out = await collectStream(
      model,
      { prompt: [], abortSignal: ctl.signal } as never,
      (d) => {
        seen.push(d);
        if (seen.length === 2) ctl.abort();
      },
      "test",
      ctl.signal,
    );
    expect(out.truncated).toBe(true);
    expect(out.text).toBe("partial text");
    expect(out.usage).toBeUndefined();
  });

  it("ai-sdk collector: a stream error with no consumer abort still throws", async () => {
    const model = {
      doStream: async () => ({
        stream: new ReadableStream<never>({
          start(c) {
            c.error(new Error("boom"));
          },
        }),
      }),
    } as unknown as SdkModel;
    await expect(collectStream(model, { prompt: [] } as never, undefined, "test", new AbortController().signal)).rejects.toThrow();
  });

  it("mock: stops generating once the signal aborts and reports only the tokens generated", async () => {
    const mock = new MockModelProvider();
    const full = await mock.dispatch({ model: "mock-1", input: "<<emit-long>>", onText: () => {} });
    const ctl = new AbortController();
    let pieces = 0;
    const cut = await mock.dispatch({
      model: "mock-1",
      input: "<<emit-long>>",
      signal: ctl.signal,
      onText: () => {
        pieces += 1;
        if (pieces === 5) ctl.abort();
      },
    });
    expect(cut.truncated).toEqual({ reason: "consumer_abort" });
    expect(pieces).toBe(5);
    expect(cut.outputText.length).toBe(200);
    expect(cut.outputText.length).toBeLessThan(full.outputText.length);
    expect(cut.usage.outputTokens).toBeLessThan(full.usage.outputTokens);
    expect(cut.usage.inputTokens).toBe(full.usage.inputTokens);
  });
});
