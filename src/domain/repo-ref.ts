export class InvalidRepoRef extends Error {}

// Owner and name become path segments of addresses the system requests later, so neither may hold "/",
// "%", "?" or "#", or be a dot segment. The pattern does not nest quantifiers, so hostile input cannot
// cause catastrophic backtracking.
const SAFE_SEGMENT = /^[\w.-]{1,100}$/; // 1-100 letters, digits, "_", "." or "-"

function isSafeSegment(segment: string): boolean {
  return SAFE_SEGMENT.test(segment) && segment !== "." && segment !== "..";
}

// A repository on github.com.
export class RepoRef {
  readonly owner: string;
  readonly name: string;

  private constructor(owner: string, name: string) {
    this.owner = owner;
    this.name = name;
  }

  static of(owner: string, name: string): RepoRef {
    // Unsafe input is not quoted back: it is exactly what this rule keeps out of URLs and messages.
    if (!isSafeSegment(owner) || !isSafeSegment(name)) {
      throw new InvalidRepoRef(
        'Owner and repository names may only contain letters, digits, ".", "_" and "-", up to 100 characters.',
      );
    }
    return new RepoRef(owner, name);
  }

  // GitHub ignores case in owner and repository names. Both are ASCII here, so lower case compares them exactly.
  equals(other: RepoRef): boolean {
    return this.owner.toLowerCase() === other.owner.toLowerCase() && this.name.toLowerCase() === other.name.toLowerCase();
  }
}
