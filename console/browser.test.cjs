// Run with Playwright installed and the loopback preview server running.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { chromium } = require('playwright');
const origin = process.env.MOIRAI_CONSOLE_TEST_URL || 'http://127.0.0.1:4173';
const launch = { headless:true, ...(process.env.MOIRAI_CHROME_PATH ? {executablePath:process.env.MOIRAI_CHROME_PATH} : {}) };
test('console workflow, safe errors, persistence, export, and responsive accessibility', async () => {
  const browser = await chromium.launch(launch);
  try {
    const context = await browser.newContext({viewport:{width:1440,height:1050}});
    const page = await context.newPage();
    const errors=[]; page.on('pageerror',error=>errors.push(error.message));
    await page.goto(origin);
    await page.locator('#run-query').click();
    await page.waitForSelector('tbody tr');
    assert.equal(await page.locator('tbody tr').count(),6);
    await page.locator('[data-view="json"]').click();
    assert.equal(JSON.parse(await page.locator('.json-output').textContent()).length,6);
    const downloaded=page.waitForEvent('download');await page.locator('#export-results').click();
    const download=await downloaded;assert.equal(download.suggestedFilename(),'moirai-sample-results.json');
    await page.locator('[data-view="table"]').click();
    await page.locator('#query').fill("SELECT * FROM notes WHERE category = 'Research'");
    await page.locator('#run-query').click();await page.waitForFunction(()=>document.querySelector('#result-count').textContent==='2 records');
    await page.locator('#save-query').click();await page.locator('#saved-name').fill('Research <script>');await page.locator('#save-form button').click();
    await page.locator('[data-page="saved"]').click();assert.equal(await page.locator('.saved-card strong').textContent(),'Research <script>');
    await page.reload();await page.locator('[data-page="saved"]').click();assert.equal(await page.locator('.saved-card').count(),1);
    await page.locator('[data-open]').click();assert.match(await page.locator('#query').inputValue(),/Research/);
    await page.locator('#new-query').click();assert.equal(await page.locator('#query').inputValue(),'');await page.locator('#toast button').click();assert.match(await page.locator('#query').inputValue(),/Research/);
    await page.locator('#query').fill('DROP TABLE notes');await page.locator('#run-query').click();await page.waitForSelector('[role="alert"]');assert.equal(await page.locator('tbody tr').count(),0);assert.ok(await page.locator('#export-results').isDisabled());
    await page.locator('#error-guide').click();assert.ok(await page.locator('#modal').isVisible());await page.keyboard.press('Escape');
    await page.locator('[data-starter="connections"]').click();await page.locator('#run-query').click();await page.waitForFunction(()=>document.querySelector('#result-count').textContent==='3 records');
    await page.locator('[data-starter="similar"]').click();await page.locator('#run-query').click();await page.waitForFunction(()=>document.querySelector('#result-count').textContent==='5 records');assert.match(await page.locator('tbody tr').first().textContent(),/note:004/);
    await page.locator('[data-page="collections"]').click();assert.equal(await page.locator('.collection-card').count(),3);
    await page.locator('[data-page="saved"]').click();await page.locator('[data-delete]').click();await page.locator('#undo-remove').click();assert.equal(await page.locator('.saved-card').count(),1);
    await page.locator('#command-button').click();await page.keyboard.press('Tab');assert.ok(await page.evaluate(()=>document.querySelector('#modal').contains(document.activeElement)));await page.keyboard.press('Escape');
    await page.locator('[data-page="query"]').click();await page.screenshot({path:process.env.MOIRAI_DESKTOP_SCREENSHOT || '/tmp/moirai-console-results.png',fullPage:true});
    await page.setViewportSize({width:390,height:844});await page.screenshot({path:process.env.MOIRAI_MOBILE_SCREENSHOT || '/tmp/moirai-console-mobile.png',fullPage:true});
    assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth),'mobile layout must not overflow');
    await page.emulateMedia({reducedMotion:'reduce'});assert.equal(await page.locator('.starter').first().evaluate(element=>getComputedStyle(element).transitionDuration),'1e-05s');
    assert.deepEqual(errors,[]);
  } finally {await browser.close();}
});

test('a first-time visitor can complete, explore, and replay the standalone demo offline', async()=>{
  const { pathToFileURL }=require('node:url');
  const path=require('node:path');
  const browser=await chromium.launch(launch);
  try {
    const context=await browser.newContext({viewport:{width:1280,height:960},offline:true});
    const page=await context.newPage();
    const errors=[];const remote=[];
    page.on('pageerror',error=>errors.push(error.message));
    page.on('request',request=>{if(/^https?:/.test(request.url()))remote.push(request.url());});
    await page.goto(pathToFileURL(path.join(__dirname,'demo.html')).href);
    await page.locator('#tour-start').click();
    for(const count of [2,3,5,1]) {
      assert.ok(await page.locator('#tour-next').isDisabled());
      await page.locator('#tour-run').click();
      await page.waitForFunction(()=>!!document.querySelector('.tour-insight'));
      assert.equal(await page.locator('tbody tr').count(),count);
      assert.ok(!(await page.locator('#tour-next').isDisabled()));
      await page.locator('#tour-next').click();
    }
    assert.match(await page.locator('.tour-complete').textContent(),/One dataset. Four ways to ask/);
    await page.locator('#tour-replay').click();
    assert.match(await page.locator('.tour-top').textContent(),/STEP 1 OF 4/);
    assert.ok(await page.locator('#tour-next').isDisabled());
    // Running unrelated or invalid text must not falsely finish a step.
    await page.locator('#query').fill('SELECT * FROM notes LIMIT 2');
    await page.locator('#run-query').click();
    await page.waitForFunction(()=>document.querySelector('#result-count').textContent==='2 records');
    assert.ok(await page.locator('#tour-next').isDisabled());
    await page.locator('#tour-exit').click();
    await page.locator('[data-starter="connections"]').click();
    await page.locator('#run-query').click();
    await page.waitForFunction(()=>document.querySelector('#result-count').textContent==='3 records');
    // Save remains usable when this file is opened directly in Chrome.
    await page.locator('#save-query').click();
    await page.locator('#saved-name').fill('My offline query');
    await page.locator('#save-form button').click();
    assert.equal(await page.locator('#saved-count').textContent(),'1');
    await page.setViewportSize({width:390,height:844});
    await page.locator('#tour-start').click();
    await page.locator('#tour-run').click();
    await page.waitForSelector('.tour-insight');
    assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
    await page.locator('#toast.visible').waitFor({state:'hidden'});
    await page.evaluate(()=>Promise.all(document.getAnimations().map(animation=>animation.finished)));
    await page.screenshot({path:'/tmp/moirai-demo-walkthrough-mobile.png',fullPage:true});
    assert.deepEqual(errors,[]);assert.deepEqual(remote,[]);
  } finally {await browser.close();}
});
