# Moirai portfolio demo

**Open [demo.html](demo.html) in a modern browser.** No installation, account,
server, API key, or network connection is needed. Download the file first if
viewing it through a repository website. It can also be placed on any static
HTTPS host without a build step; no public deployment is configured here.

Choose **Start walkthrough** to explore a fictional research notebook:

1. Find research notes using a structured category filter.
2. Follow explicit links to related ideas.
3. Rank notes by exact cosine similarity of fixed sample vectors.
4. Combine the filter, links, and ranking to answer one focused question.

Each step loads a runnable example, explains the result, and unlocks the next
step only after that example succeeds. Go back, exit, or replay at any time.
Afterward, explore independently, edit supported sample queries, save them in
your browser, or export the results. Restarting the tour preserves saved queries.
The demo explains a knowledge/retrieval use case without requiring query syntax.

For source development, serve this directory and open the loopback URL:

```sh
python3 -m http.server 4173 --bind 127.0.0.1
```

The interface has three working read-only sample query starters plus a unified walkthrough query, exact-match
record filters, table and JSON results, JSON download, local saved queries with
removal undo, keyboard actions, guidance, empty states, and actionable errors.
It supports narrow screens, keyboard navigation, native modal focus handling,
announced feedback, and reduced motion. No external fonts, scripts, or packages
are fetched. Run the sample-model tests with `node --test model.test.mjs`.

All records and embeddings are fictional and evaluated in the browser. This is
a UX preview, not a live instance console. The deliberately small evaluator is
not the server parser or an assertion of query-engine compatibility. Saved
query text is stored only when requested, in this browser's localStorage; it is
not encrypted. Do not save secrets on shared devices.

Live queries, identity/session management, instance discovery, operational
status, backup controls, and deployment remain unconnected. Integrating them
requires a reviewed authenticated backend boundary; client certificate private
keys must remain outside the browser. No availability, durability, performance,
or release qualification claims are made by this preview.

## Browser verification

With the local server running and Playwright available to Node, run:

```sh
node --test browser.test.cjs
```

Set `MOIRAI_CHROME_PATH` to an installed Chromium/Chrome executable when the
Playwright-managed browser is unavailable. `NODE_PATH` can select an existing
Playwright installation. `MOIRAI_CONSOLE_TEST_URL` selects a different local
preview URL. The test uses an isolated browser context and covers starter
queries, filters, table/JSON switching, download, save/reload/remove/undo,
unsupported-query errors, modal focus, mobile overflow, and reduced motion.
It saves desktop and mobile screenshots to the temporary directory. CI runs
the dependency-free sample-model tests; the browser test currently runs locally.

## Rebuild the standalone file

After changing HTML, CSS, model, or application code, run from the repository root:

```sh
python3 console/build_demo.py
python3 console/build_demo.py --check
node --test console/model.test.mjs
```

The builder embeds only the local stylesheet and JavaScript. CI checks that the
committed standalone file matches its sources. The browser suite also opens that
file with networking disabled and verifies all four walkthrough steps, completion,
replay, independent exploration, local saving, and the mobile layout. The tour is
a demonstration of concepts, not evidence that a Rust server is running.
