import { randomUUID } from "node:crypto";
import fs from "node:fs";
import type { IncomingMessage, ServerResponse } from "node:http";
import path from "node:path";
import { fileURLToPath, URL } from "node:url";
import type { Plugin } from "vite";

import type { BenchJob, BenchResult, JobStatus } from "../../blockchain/scripts/lib/bench-protocol.js";

/**
 * Dev-only endpoints for the device benchmark.
 *
 * `/__bench` brokers jobs between bench.html and the driving script
 * (blockchain/scripts/lib/executors.ts). A job can be claimed once, so a tab
 * Chrome restores cannot start a second prover. Jobs stay in memory only: their
 * inputs can be personal data.
 *
 * `/__dev/timings` appends the real flow's step timings to benchmark/results/e2e.csv.
 */

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const E2E_CSV = path.join(ROOT, "benchmark", "results", "e2e.csv");
const E2E_HEADER =
  "recorded_at,run,page,device,browser,flow,outcome,step,offset_ms,duration_ms,note";

interface Entry {
  job: BenchJob;
  state: JobStatus["state"];
  phase?: string;
  lastSeen: number;
  result?: BenchResult;
}

/** A circuit and its inputs come to a few megabytes; far past that is a mistake. */
const MAX_BODY = 64 * 1024 * 1024;

export function benchPlugin(): Plugin {
  const jobs = new Map<string, Entry>();

  return {
    name: "zk-eudi-bench",
    apply: "serve",

    configureServer(server) {
      server.middlewares.use("/__bench", (request, response) => {
        route(jobs, request, response).catch((error) =>
          reply(response, 500, {
            error: error instanceof Error ? error.message : String(error),
          }),
        );
      });

      server.middlewares.use("/__dev/timings", (request, response) => {
        if (request.method !== "POST") return reply(response, 405, { error: "POST only" });
        readJson(request)
          .then((body) => {
            appendTimings(body as TimingReport);
            reply(response, 204);
          })
          .catch((error) =>
            reply(response, 400, {
              error: error instanceof Error ? error.message : String(error),
            }),
          );
      });
    },
  };
}

/** What src/timing.ts posts: one action of the holder's, and its steps. */
interface TimingReport {
  run: string;
  page: number;
  flow: string;
  outcome: string;
  note?: string;
  startedAt: number;
  endedAt?: number;
  device?: string;
  browser?: string;
  steps: { step: string; offsetMs: number; durationMs: number }[];
}

/**
 * One row for the action as a whole ("total", with the error or the restart
 * cause as its note), then one per step, in the order they started.
 */
function appendTimings(report: TimingReport) {
  const common = [
    new Date().toISOString(),
    report.run,
    String(report.page),
    report.device ?? "",
    report.browser ?? "",
    report.flow,
    report.outcome,
  ];
  const total = report.endedAt === undefined ? "" : String(report.endedAt - report.startedAt);
  const rows = [
    [...common, "total", "0", total, report.note ?? ""],
    ...[...report.steps]
      .sort((a, b) => a.offsetMs - b.offsetMs)
      .map((step) => [...common, step.step, String(step.offsetMs), String(step.durationMs), ""]),
  ];
  const fresh = !fs.existsSync(E2E_CSV);
  fs.mkdirSync(path.dirname(E2E_CSV), { recursive: true });
  fs.appendFileSync(
    E2E_CSV,
    (fresh ? `${E2E_HEADER}\n` : "") + rows.map((row) => row.map(csv).join(",")).join("\n") + "\n",
  );
}

function csv(value: string): string {
  return /[",\r\n]/.test(value) ? `"${value.replace(/"/g, '""')}"` : value;
}

async function route(
  jobs: Map<string, Entry>,
  request: IncomingMessage,
  response: ServerResponse,
) {
  const { pathname } = new URL(request.url ?? "/", "http://localhost");
  const [, collection, id, action = ""] = pathname.split("/");
  const method = request.method ?? "GET";

  if (pathname === "/ping") return reply(response, 200, { jobs: jobs.size });
  if (collection !== "jobs") {
    return reply(response, 404, { error: `no bench endpoint ${pathname}` });
  }

  if (!id) {
    if (method !== "POST") return reply(response, 405, { error: "POST a job" });
    const job = (await readJson(request)) as BenchJob;
    const created = randomUUID().slice(0, 8);
    jobs.set(created, { job, state: "queued", lastSeen: Date.now() });
    return reply(response, 201, { id: created });
  }

  const entry = jobs.get(id);
  if (!entry) return reply(response, 404, { error: `no job ${id}` });

  switch (`${method} ${action}`) {
    case "GET ":
      return reply(response, 200, status(entry));

    case "DELETE ":
      jobs.delete(id);
      return reply(response, 204);

    case "POST claim":
      if (entry.state !== "queued") {
        return reply(response, 409, { error: `job ${id} is already ${entry.state}` });
      }
      entry.state = "claimed";
      entry.lastSeen = Date.now();
      return reply(response, 200, entry.job);

    case "POST progress": {
      const { phase } = (await readJson(request)) as { phase?: string };
      entry.lastSeen = Date.now();
      if (phase) entry.phase = phase;
      return reply(response, 204);
    }

    case "POST result":
      entry.result = (await readJson(request)) as BenchResult;
      entry.state = "done";
      entry.lastSeen = Date.now();
      return reply(response, 204);

    default:
      return reply(response, 405, { error: `${method} ${action} is not a bench action` });
  }
}

function status(entry: Entry): JobStatus {
  return {
    state: entry.state,
    ...(entry.phase ? { phase: entry.phase } : {}),
    ...(entry.state === "claimed" ? { silentMs: Date.now() - entry.lastSeen } : {}),
    ...(entry.result ? { result: entry.result } : {}),
  };
}

function readJson(request: IncomingMessage): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    request.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size > MAX_BODY) {
        reject(new Error(`body larger than ${MAX_BODY} bytes`));
        request.destroy();
        return;
      }
      chunks.push(chunk);
    });
    request.on("end", () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}"));
      } catch (error) {
        reject(error);
      }
    });
    request.on("error", reject);
  });
}

function reply(response: ServerResponse, status: number, body?: unknown) {
  response.statusCode = status;
  if (body === undefined) {
    response.end();
    return;
  }
  response.setHeader("Content-Type", "application/json");
  response.end(JSON.stringify(body));
}
