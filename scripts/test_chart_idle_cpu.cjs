const assert=require('node:assert/strict'),vm=require('node:vm'),fs=require('node:fs');
let frames=new Map(),id=0,intersection,resize;
const media={matches:false,addEventListener(){}};
const context={console,Map,matchMedia:()=>media,navigator:{hardwareConcurrency:4,deviceMemory:4},window:{addEventListener(){}},document:{hidden:false,addEventListener(){}},requestAnimationFrame:fn=>{frames.set(++id,fn);return id},cancelAnimationFrame:n=>frames.delete(n),IntersectionObserver:class{constructor(fn){intersection=fn}observe(){}unobserve(){}},ResizeObserver:class{constructor(fn){resize=fn}observe(){}unobserve(){}},performance:{now:()=>100},devicePixelRatio:1,getComputedStyle:()=>({getPropertyValue:()=> '#123456'})};
vm.createContext(context);vm.runInContext(fs.readFileSync(process.argv[2]||'web/charts.js','utf8')+';globalThis.ChartsTest=Charts;',context);
const canvas={clientWidth:0,clientHeight:40,width:0,height:0,getContext:()=>new Proxy({},{get:()=>()=>{}})};
context.ChartsTest.set(canvas,[[1,5,100]],'ring',true);
intersection([{target:canvas,isIntersecting:true}]);
for(let i=0;i<10&&frames.size;i++){const work=[...frames.values()];frames.clear();for(const fn of work)fn(100+i*100)}
assert.equal(frames.size,0,'zero-width chart must stop requesting animation frames');
assert.equal(context.ChartsTest.stats.draws,0);
canvas.clientWidth=100;
assert.equal(typeof resize,'function','ResizeObserver must resume revealed charts');
resize([{target:canvas}]);
assert.equal(frames.size,1,'revealed chart schedules one frame');
for(const fn of [...frames.values()]){frames.clear();fn(1200)}
assert.equal(context.ChartsTest.stats.draws,1);assert.equal(frames.size,0);
context.ChartsTest.remove(canvas);resize([{target:canvas}]);assert.equal(frames.size,0);
console.log('PASS: zero-width charts idle, resize redraws once, removed charts stay idle');
