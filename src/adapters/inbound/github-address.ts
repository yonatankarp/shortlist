import { InvalidRepoRef, type RepoAddressScheme, RepoRef } from "../../domain/repo-ref.ts";

const HOST = "github.com";
const EXAMPLE = `https://${HOST}/expressjs/express`;
const WEB_PROTOCOLS: readonly string[] = Object.freeze(["https:", "http:"]);
const NOT_A_WEB_ADDRESS = `This is not a web address. Paste the repository's URL, for example ${EXAMPLE}.`;

// github.com's repository addresses: a pasted URL is read into a RepoRef, and a RepoRef is written back as
// github.com/<owner>/<name>.
export const gitHubAddressScheme: RepoAddressScheme = Object.freeze<RepoAddressScheme>({
  parse,
  addressOf: ({ owner, name }) => `${HOST}/${owner}/${name}`,
  example: `https://${HOST}/owner/name`,
});

// Without a scheme, a reference whose first part is a host name (it has a dot) is read as https.
function urlOf(text: string): URL | null {
  if (URL.canParse(text)) return URL.parse(text);
  return /^[^/]*\./.test(text) ? URL.parse(`https://${text}`) : null;
}

type UrlRule = { readonly breaks: (url: URL) => boolean; readonly message: string };

// A URL is refused for the first of these it breaks: not a web address, credentials in it, or another host.
const URL_RULES: readonly UrlRule[] = Object.freeze([
  { breaks: (url: URL) => !WEB_PROTOCOLS.includes(url.protocol), message: NOT_A_WEB_ADDRESS },
  {
    breaks: (url: URL) => Boolean(url.username || url.password),
    message: "Remove the credentials from the URL. Public repositories need none, and we never store them.",
  },
  {
    breaks: (url: URL) => url.hostname.replace(/^www\./, "") !== HOST,
    message: `Only ${HOST} repositories can be scanned. Paste the repository's URL, for example ${EXAMPLE}.`,
  },
]);

// Turns a URL a customer pasted into a RepoRef. URL syntax is a transport detail, so it is parsed here with
// the standard URL class; RepoRef.of then checks that owner and name are safe in a path. Credentials are
// rejected before any part of the URL could appear in a message, and no message quotes the URL.
function parse(input: string): RepoRef {
  const url = urlOf(input.trim());
  if (!url) throw new InvalidRepoRef(NOT_A_WEB_ADDRESS);
  const broken = URL_RULES.find(({ breaks }) => breaks(url));
  if (broken) throw new InvalidRepoRef(broken.message);
  return repoRefOf(url);
}

// The repository a github.com URL's path names: exactly an owner and a name, without a trailing .git.
function repoRefOf(url: URL): RepoRef {
  const [owner, name, ...more] = url.pathname.replace(/\/$/, "").split("/").slice(1);
  if (!owner || !name || more.length > 0) {
    throw new InvalidRepoRef(`Link to the repository itself, for example ${EXAMPLE}, not to a user, branch or file.`);
  }
  return RepoRef.of(owner, name.replace(/\.git$/, ""));
}
