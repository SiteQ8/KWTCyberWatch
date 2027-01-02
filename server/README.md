# Visitor limits

A small Cloudflare Worker for the exposure page. Before each check the page asks it for permission.

- It allows 30 checks a day and 8 in five minutes for each IP address. Many phones can share one address, so this is above the page's own limit of ten.
- After 50 refusals in a day it blocks the address for 7 days.
- It keeps the IP address, country, time and domain of each check for 30 days, then deletes them.
- The private page at `/admin` shows the log, and lets the owner block or unblock an address and download the log. It needs the password in `ADMIN_KEY`.

It limits this page. It cannot stop someone from asking the public sources directly.

## Set it up

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/SiteQ8/KWTCyberWatch/tree/main/server)

1. Press the button and sign in to Cloudflare. The free plan is enough to start.
2. Write a password of at least 16 characters in `ADMIN_KEY`. Keep it to yourself.
3. Put the address that Cloudflare gives you in `GATE` in `exposure.html`.

From a computer: `npm install`, then `npx wrangler d1 create kwtcyberwatch-limits` and put the ID in `wrangler.jsonc`, `npx wrangler deploy`, and `npx wrangler secret put ADMIN_KEY`.

## Test it

`node --test` in this folder. It needs Node 22.13 or later.
