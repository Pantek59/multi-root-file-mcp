import { describe, expect, it } from "vitest";
import { FsError, httpStatusFor, relForMessage } from "../../src/errors.js";
import { etagFor, etagMatches, formatEtag, parseEtag } from "../../src/etag.js";
import { mimeTypeFor } from "../../src/mime.js";

describe("etag", () => {
  it("formats as quoted <size>-<mtimeMs> (documented weak identifier)", () => {
    expect(etagFor(123, 456)).toBe('"123-456"');
    expect(parseEtag('"123-456"')).toBe("123-456");
    expect(parseEtag('W/"123-456"')).toBe("123-456");
    expect(formatEtag("123-456")).toBe('"123-456"');
  });

  it("matches If-Match lists with star and weak prefix", () => {
    expect(etagMatches('"111-222"', '"111-222"')).toBe(true);
    expect(etagMatches('W/"111-222"', '"111-222"')).toBe(true);
    expect(etagMatches('"x-y", "111-222"', '"111-222"')).toBe(true);
    expect(etagMatches("*", '"111-222"')).toBe(true);
    expect(etagMatches('"aaa-bbb"', '"111-222"')).toBe(false);
    expect(etagMatches('"111-223"', '"111-222"')).toBe(false);
  });
});

describe("httpStatusFor mapping", () => {
  const cases: [FsError["kind"], number][] = [
    ["NotFound", 404],
    ["AlreadyExists", 409],
    ["PermissionDenied", 403],
    ["Conflict", 409],
    ["TooLarge", 413],
    ["InvalidPath", 400],
    ["NotAFile", 400],
    ["NotADirectory", 400],
    ["NotEmpty", 409],
  ];
  for (const [kind, status] of cases) {
    it(`maps ${kind} -> ${status}`, () => {
      expect(httpStatusFor(new FsError(kind, "msg", "rel"))).toBe(status);
    });
  }
  it("non-FsError maps to 500", () => {
    expect(httpStatusFor(new Error("x"))).toBe(500);
  });
});

describe("mime", () => {
  it("maps common extensions with charset for text", () => {
    expect(mimeTypeFor("a.png")).toBe("image/png");
    expect(mimeTypeFor("notes.md")).toBe("text/markdown; charset=utf-8");
    expect(mimeTypeFor("dir/data.json")).toBe("application/json; charset=utf-8");
    expect(mimeTypeFor("noext")).toBe("application/octet-stream");
    expect(mimeTypeFor("UPPER.TXT")).toBe("text/plain; charset=utf-8");
  });
});

describe("relForMessage", () => {
  it("shows 'the root' for empty rel", () => {
    expect(relForMessage("")).toBe("the root");
    expect(relForMessage("a/b")).toBe("a/b");
  });
});
