const DEFAULT_BASE_URL = "http://127.0.0.1:11434/v1"; // the usual address of a local model server
const LOOPBACK: readonly string[] = Object.freeze(["localhost", "127.0.0.1", "[::1]"]);

export type ChatCompletionsConfig = {
  readonly baseUrl: string;
  readonly model: string;
  readonly apiKey: string | undefined;
};

const isWebUrl = (url: URL | null): url is URL => url?.protocol === "http:" || url?.protocol === "https:";
// Plain HTTP to another machine.
const crossesInPlainText = ({ protocol, hostname }: URL): boolean => protocol === "http:" && !LOOPBACK.includes(hostname);

// The base URL and key, as the checks read them.
type ConfigCheck = { readonly url: URL | null; readonly apiKey: string | undefined };

type ConfigRule = { readonly breaks: (check: ConfigCheck) => boolean; readonly message: string };

// What stops the server from starting, checked in this order; the first that breaks is the error.
const CONFIG_RULES: readonly ConfigRule[] = Object.freeze([
  { breaks: ({ url }) => !isWebUrl(url), message: "LLM_BASE_URL must be an http or https URL." },
  {
    breaks: ({ url, apiKey }) => apiKey !== undefined && isWebUrl(url) && crossesInPlainText(url),
    message: "LLM_API_KEY would be sent over plain HTTP. Use an https LLM_BASE_URL, or a server on this machine.",
  },
]);

// The model from LLM_BASE_URL, LLM_MODEL and LLM_API_KEY; none without LLM_MODEL. Throws, so the server does not
// start, for a base URL that is not http or https, or a key that would cross the network in plain text.
export function chatCompletionsConfig(
  env: Readonly<Record<string, string | undefined>>,
): ChatCompletionsConfig | undefined {
  const model = env.LLM_MODEL;
  if (!model) return undefined;
  const baseUrl = (env.LLM_BASE_URL || DEFAULT_BASE_URL).replace(/\/+$/, "");
  const apiKey = env.LLM_API_KEY || undefined;
  const broken = CONFIG_RULES.find(({ breaks }) => breaks({ url: URL.parse(baseUrl), apiKey }));
  if (broken) throw new Error(broken.message);
  return Object.freeze({ baseUrl, model, apiKey });
}
