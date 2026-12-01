import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { InvalidRepoRef, RepoRef } from "../../domain/repo-ref.ts";
import { gitHubAddressScheme } from "./github-address.ts";

function rejection(input: string): string {
  try {
    gitHubAddressScheme.parse(input);
  } catch (error) {
    if (error instanceof InvalidRepoRef) return error.message;
    throw error;
  }
  assert.fail(`expected ${input} to be rejected`);
}

// The owner and name a URL should read as.
type RepoName = Pick<RepoRef, "owner" | "name">;

function assertRef(input: string, expected: RepoName): void {
  const ref = gitHubAddressScheme.parse(input);
  assert.deepEqual({ owner: ref.owner, name: ref.name }, expected);
}

const EXPRESS: RepoName = { owner: "expressjs", name: "express" };
const NOT_A_URL = /^This is not a web address\. Paste the repository's URL, for example https:\/\/github\.com\/expressjs\/express\.$/;
const OTHER_HOST = /^Only github\.com repositories can be scanned/;
const NOT_THE_REPOSITORY = /^Link to the repository itself/;
const UNSAFE_NAME = /^Owner and repository names may only contain/;
const CREDENTIALS = /^Remove the credentials from the URL/;

describe("gitHubAddressScheme.parse", () => {
  test("a plain repository URL", () => {
    assertRef("https://github.com/expressjs/express", EXPRESS);
  });

  test("a URL copied with extras", () => {
    assertRef("https://www.github.com/expressjs/express.git/?tab=readme#install", EXPRESS);
  });

  test("surrounding whitespace", () => {
    assertRef(" https://github.com/expressjs/express ", EXPRESS);
  });

  test("http is accepted too, and the host's letter case does not matter", () => {
    assertRef("http://github.com/expressjs/express", EXPRESS);
    assertRef("https://GitHub.com/expressjs/express", EXPRESS);
  });

  test("a URL without a scheme", () => {
    assertRef("github.com/expressjs/express", EXPRESS);
    assertRef("www.github.com/expressjs/express", EXPRESS);
  });

  test("a reference without a scheme is read as https only when its first part is a host name", () => {
    assert.match(rejection("expressjs/express"), NOT_A_URL);
    assert.match(rejection("example.com/expressjs/express"), OTHER_HOST);
    assert.match(rejection("ghp_secret123@github.com/expressjs/express"), CREDENTIALS);
  });
});

describe("Requirement: A scan starts from a public GitHub repository URL", () => {
  test("text that is not a URL", () => {
    assert.match(rejection("expressjs/express"), NOT_A_URL);
  });

  test("an SSH clone address or another scheme is not a URL we accept", () => {
    assert.match(rejection("git@github.com:expressjs/express.git"), NOT_A_URL);
    assert.match(rejection("ftp://github.com/expressjs/express"), NOT_A_URL);
  });

  test("another host", () => {
    assert.match(rejection("https://example.com/expressjs/express"), OTHER_HOST);
  });

  test("Scenario: Not a repository", () => {
    for (const input of ["https://github.com/expressjs", "https://github.com/expressjs/express/tree/main", "https://github.com//express"]) {
      assert.match(rejection(input), NOT_THE_REPOSITORY, input);
    }
  });

  test("an owner or name that is not safe", () => {
    assert.match(rejection("https://github.com/expressjs/bad~name"), UNSAFE_NAME);
    assert.match(rejection("https://github.com/expressjs/a%2Fb"), UNSAFE_NAME);
  });

  test("a token in the URL", () => {
    const message = rejection("https://ghp_secret123@github.com/expressjs/express");
    assert.match(message, CREDENTIALS);
    assert.ok(!message.includes("ghp_secret123"));
  });

  test("Scenario: Credentials in the URL", () => {
    const message = rejection("https://user:token@github.com/expressjs/express");
    assert.match(message, CREDENTIALS);
    for (const part of ["user", "token", "github.com", "expressjs"]) assert.ok(!message.toLowerCase().includes(part), part);
  });
});

describe("gitHubAddressScheme.addressOf", () => {
  test("is the address parse reads back as the same repository", () => {
    assert.equal(gitHubAddressScheme.addressOf(RepoRef.of("expressjs", "express")), "github.com/expressjs/express");
    assertRef(gitHubAddressScheme.addressOf(RepoRef.of("expressjs", "express")), EXPRESS);
  });
});

describe("gitHubAddressScheme.example", () => {
  test("is the form of a repository URL, which parse reads", () => {
    assert.equal(gitHubAddressScheme.example, "https://github.com/owner/name");
    assertRef(gitHubAddressScheme.example, { owner: "owner", name: "name" });
  });
});

describe("gitHubAddressScheme", () => {
  test("cannot be changed", () => {
    assert.ok(Object.isFrozen(gitHubAddressScheme));
  });
});
