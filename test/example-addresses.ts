// A fake repository address scheme for the tests of the code that is passed one: the presenter and the server.
import { InvalidRepoRef, type RepoAddressScheme, RepoRef } from "../src/domain/repo-ref.ts";

const EXAMPLE_HOST = "example.com";

// A host other than github.com, so a test can tell that the address scheme passed in is the one used: it reads and
// writes "example.com/<owner>/<name>", and refuses any other address.
export const EXAMPLE_ADDRESSES: RepoAddressScheme = Object.freeze<RepoAddressScheme>({
  parse(input) {
    const [host, owner = "", name = ""] = input.split("/");
    if (host !== EXAMPLE_HOST) throw new InvalidRepoRef(`Only ${EXAMPLE_HOST} repositories.`);
    return RepoRef.of(owner, name);
  },
  addressOf: ({ owner, name }) => `${EXAMPLE_HOST}/${owner}/${name}`,
  example: `${EXAMPLE_HOST}/owner/name`,
});
