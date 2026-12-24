// M122 / ADR-093 fixture. Root middleware (App Router, no /src) is the ONLY
// authorization check in this app: that is the CVE-2025-29927 precondition.
import { NextResponse, type NextRequest } from "next/server";

const SESSION = "m122-fixture-session";

export function middleware(request: NextRequest) {
  if (request.cookies.get("session")?.value === SESSION) {
    return NextResponse.next();
  }
  return NextResponse.redirect(new URL("/login", request.url), 307);
}

export const config = { matcher: ["/admin"] };
