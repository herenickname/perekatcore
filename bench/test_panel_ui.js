// Offline SVG/layout smoke test. No browser, sockets or third-party packages.
const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const elements = new Map();
const get = id => {
  if (!elements.has(id)) elements.set(id, {
    hidden:false, parentElement:{hidden:false}, clientHeight:240,
    addEventListener(){}, setAttribute(){}, style:{}
  });
  return elements.get(id);
};
const context = vm.createContext({
  document:{getElementById:get,querySelector:get, addEventListener(){}, querySelectorAll:()=>[]},
  window:{addEventListener(){}}, ResizeObserver:class {observe(){}}, assert
});
const app = fs.readFileSync('web/app.js','utf8');
vm.runInContext(app.slice(0,app.lastIndexOf('\nrender();')), context);
vm.runInContext(`
data = {started_ms:1700000000000, latest:{realtime_path:0, paths:[{
  id:0,qos:{rate_kbps:500},name:'<unsafe>',transport_ready:true,inner_mtu:1400
}]}};
samples = [0,500,1000].map(t=>({t,rx:t,tx:t,realtime:0,switches:t===500?1:0,
  gateway:[t/500,0,0],queue:[1500],reasons:[0],jitter:[1200],paths:[[t,t,5000,10,true]]}));
for (const width of [320,390,768,1440]) {
  $('plot').clientWidth=width-36;
  for(range of [1,5,15,60,1440,10080]) {
    const step = intervals[range]?.[1] || 500;
    archive = {range,start:data.started_ms,points:[-step,0].map(t=>bucket({
      end:t+data.started_ms,observed:500,switches:1,realtime:0,bytes:[40,30],
      repairs:1,paths:[{qos_delay:[1500,1],rtt:[5000,1],loss:[10,1],jitter:[1200,1],state:[250,250,0,0,0],bytes:[40,30]}]
    }, data.started_ms))};
    for(mode of ['speed','rtt','jitter','loss','queue']) {
      drawPlot();
      assert.match($('chart').innerHTML,/stroke-dasharray/);
      assert.doesNotMatch($('chart').innerHTML,/NaN|undefined|Infinity/);
      assert.doesNotMatch($('quality').innerHTML,/<unsafe>/);
      if(range>15) assert.match($('quality').innerHTML,/Нет связи 500 мс/);
      assert.ok(chart.left < chart.right && chart.right < width);
      if(mode==='loss') assert.equal(chart.points[0].y[0],1);
      if(mode==='jitter') assert.equal(chart.points[0].y[0],1.2);
    }
  }
}
data.latest.failover = {backup_active:true};
samples.forEach((s,i) => s.failover = {backup_active:i>0, switches:+(i>0),
  timeouts:+(i===2), unavailable:i===2});
renderEvents();
assert.match($('events-body').innerHTML,/Восстановлены объекты шлюза/);
assert.match($('chart').innerHTML,/Шлюз восстановлен/);
assert.match($('events-body').innerHTML,/Выбран резервный VPS/);
assert.match($('events-body').innerHTML,/Оба VPS недоступны/);
assert.match($('events-body').innerHTML,/Таймаут проверки основного VPS/);
archive.points[1].server_switches = 2;
archive.points[1].unavailable_ms = 500;
drawPlot();
assert.match($('quality').innerHTML,/Смена VPS · 2/);
assert.match($('quality').innerHTML,/Оба недоступны · 500 мс/);
archive = null;
drawPlot();
assert.equal(chart.points.length,0);
`,context);

// Exercise the actual click handler without sending any traffic.
async function diagnostics() {
  let click, calls = 0;
  get('explain').addEventListener = (event, handler) => {
    assert.equal(event, 'click');
    click = handler;
  };
  get('client-ip').value = '192.168.1.5';
  get('destination').value = ' private.test ';
  context.fetch = async (url, options) => {
    calls++;
    assert.equal(url, '/api/explain');
    assert.equal(options.headers['X-Perekat-Target'], 'private.test');
    assert.equal(options.headers['X-Perekat-Client'], '192.168.1.5');
    assert.equal(options.credentials, 'omit');
    assert.equal(options.cache, 'no-store');
    assert.equal(options.redirect, 'error');
    return {ok:calls < 3, json:async () => ({
      configured_transports:['tls'], route:'tunnel', reason:'domain', dns:'tunnel',
      observed_ready:calls === 1 ? [] : undefined
    })};
  };
  vm.runInContext(app.slice(app.lastIndexOf("$('explain').addEventListener")), context);
  assert.equal(calls, 0);
  for (const expected of [/нет готовых/, /нет данных/, /Проверьте IPv4/]) {
    await click();
    assert.match(get('forecast').textContent, expected);
    assert.equal(get('explain').disabled, false);
  }
  assert.equal(calls, 3);
}
diagnostics().catch(error => { console.error(error); process.exitCode = 1; });
