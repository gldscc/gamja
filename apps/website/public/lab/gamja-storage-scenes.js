(() => {
  "use strict";
  const $ = id => document.getElementById(id);
  if (!window.Konva) {
    $("drawing").textContent = "Failed to load 2D canvas library. Check that konva-10.9.1.min.js is in the same directory.";
    return;
  }
  const C = { ink:"#202523", muted:"#515d57", line:"#98a19c", white:"#fff", paper:"#f4f5f5", old:"#e4e7e5", blue:"#24647e", bluePale:"#dceef4", amber:"#815423", amberPale:"#f4e6d2", board:"#dfe9e4" };
  const K = window.Konva;
  const stage = new K.Stage({ container:"drawing",width:1,height:1 });
  const layer = new K.Layer({ listening:false });
  stage.add(layer);
  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
  let chapter=0, step=0, stopped=false, placement="one", timer=null, tweens=[];
  let position=0;
  const chapters = [
    { key:"memory", title:"RAM and SSD", notes:"Buffered writes sit in RAM until synced. Power loss before sync discards RAM while committed SSD state survives.", steps:[
      ["Committed value A","SSD holds committed value A. RAM working buffer is empty."],
      ["New value B only in RAM","The kernel holds B in volatile RAM. At this moment, the SSD still holds A."],
      ["Sync B to SSD","After fsync/fdatasync completes, B is durable on SSD."]
    ]},
    { key:"journal", title:"OverlayWal and ACK", notes:"Write-Back Delta Overlay writes payload bytes first, persists the approval proof second, updates the read view, and then sends ACK.", steps:[
      ["Base index points to A","Clients read committed value A."],
      ["Persist payload B first","Even if B is on disk, recovery ignores it without an approval proof."],
      ["Persist B approval proof","Recovery proof is durable. The client has not received ACK yet."],
      ["Expose B and send ACK","Readers see B and ACK reaches the client. Checkpoint to the base tree runs later."]
    ]},
    { key:"checkpoint", title:"Checkpoints and Read Views", notes:"COW writes modified index pages and publishes a new root while protecting blocks still pinned by active read views or recovery roots.", steps:[
      ["Active root points to A","An in-flight read pins this root. B is committed in the OverlayWal."],
      ["Publish new COW root","The new root points directly to already-persisted B payload bytes without copying them."],
      ["Two concurrent read views","The older view reads A; the newer view reads B. A's blocks are never reclaimed while pinned."],
      ["Reclaim after unpin","Only after active reads and recovery roots drop A does Online Epoch GC mark A reclaimable."]
    ]},
    { key:"owners", title:"Micro-Stores and Physical Disks", notes:"Each physical disk owns an independent Micro-Store without cross-disk mutexes, while requests on the same object serialize at its shard owner.", steps:[
      ["Independent writes A and B","Route two unrelated requests across shard owners and physical SSDs."],
      ["Shared SSD vs separate SSD","Independent owners still share bandwidth on one SSD; separate SSDs run independent queues."],
      ["Next write to same object","Conditional writes and versioning for the same object serialize at its shard owner."]
    ]}
  ];

  function box(x,y,w,h,options={}) { const n=new K.Rect({x,y,width:w,height:h,cornerRadius:8,fill:C.white,stroke:C.line,strokeWidth:1,...options});layer.add(n);return n; }
  function label(text,x,y,width,size=15,fill=C.ink,bold=false) {
    const n=new K.Text({x,y,width,text,align:"center",fontFamily:"Inter, -apple-system, Arial, sans-serif",fontSize:size,fontStyle:bold?"bold":"normal",fill,verticalAlign:"middle",lineHeight:1.25});layer.add(n);return n;
  }
  function pipe(points,active=true) {
    layer.add(new K.Arrow({points,stroke:active?C.blue:C.line,fill:active?C.blue:C.line,strokeWidth:2.1,pointerLength:8,pointerWidth:7,lineCap:"round",lineJoin:"round"}));
  }
  function chip(x,y,w,h,kind="old") {
    const fill=kind==="new"?C.bluePale:kind==="proof"?C.amberPale:C.old;
    const edge=kind==="new"?C.blue:kind==="proof"?C.amber:C.line;
    return new K.Rect({x,y,width:w,height:h,cornerRadius:5,fill,stroke:edge,strokeWidth:1.4});
  }
  function tile(value,x,y,kind="old",from=null) {
    const group=new K.Group({x,y});
    group.add(chip(-18,-15,36,30,kind),new K.Text({x:-18,y:-15,width:36,height:30,text:value,fontFamily:"Arial",fontSize:16,fontStyle:"bold",align:"center",verticalAlign:"middle",fill:kind==="proof"?C.amber:C.ink}));
    layer.add(group);
    if (from && !reduce) {
      group.position({x:from[0],y:from[1]});
      const tween=new K.Tween({node:group,duration:.46,x,y,easing:K.Easings.EaseInOut});
      tweens.push(tween);tween.play();
    }
  }
  function ram(x,y) {
    box(x-71,y-28,142,60,{fill:C.board,cornerRadius:6});
    for(let i=0;i<4;i++){
      box(x-60+i*31,y-12,23,20,{fill:"#4c6056",stroke:"#4c6056",cornerRadius:2});
      for(let k=0;k<3;k++) box(x-57+i*31+k*6,y+22,3,8,{fill:"#97805b",stroke:"#97805b",cornerRadius:0});
    }
    label("RAM",x-74,y-57,148,16,C.ink,true);
  }
  function ssd(x,y,name="SSD") {
    box(x-69,y-37,138,76,{fill:C.board,cornerRadius:7});
    for(let i=0;i<3;i++) box(x-57+i*30,y-18,23,25,{fill:"#445750",stroke:"#445750",cornerRadius:3});
    box(x+39,y-15,19,28,{fill:"#66746c",stroke:"#66746c",cornerRadius:2});
    layer.add(new K.Circle({x:x+55,y:y+23,radius:3,fill:"#86704f"}));
    label(name,x-75,y-67,150,16,C.ink,true);
  }
  function computer(x,y) {
    box(x-59,y-37,118,70,{fill:"#394440",stroke:"#394440",cornerRadius:6});
    box(x-52,y-30,104,53,{fill:"#edf3f0",stroke:"#edf3f0",cornerRadius:3});
    box(x-5,y+31,10,13,{fill:C.line,stroke:C.line,cornerRadius:0});
    box(x-23,y+43,46,5,{fill:C.line,stroke:C.line,cornerRadius:1});
    label("Client",x-63,y-65,126,15,C.ink,true);
  }
  function drawMemory(w,m,animate) {
    const x1=w*.25,x2=w*.75,y=119;
    ram(x1,y);ssd(x2,y);
    if (!stopped) pipe([x1+78,y,x2-78,y],step===2);
    if (step>0&&!stopped) tile("B",x1,y+65,"new");
    tile(step===2?"B":"A",x2,y+65,step===2?"new":"old",animate&&step===2&&!stopped?[x1,y+65]:null);
    label(stopped?"Power cut · RAM lost":"Volatile",x1-85,y+99,170,m?13:15,C.muted);
    label("Survives power cut",x2-85,y+99,170,m?13:15,C.muted);
  }
  function drawJournal(w,m,animate) {
    const client=m?w*.23:112, disk=m?w*.75:w-125,y=108;
    computer(client,y);ssd(disk,y);
    if(!stopped) pipe([client+68,y-3,disk-78,y-3],step>0);
    const visible=stopped?(step>=2?"B":"A"):(step===3?"B":"A");
    tile(visible,client,y-6,visible==="B"?"new":"old",animate&&step===3&&!stopped?[disk,y-6]:null);
    const left=w*.5-103, right=w*.5+103, bottom=m?238:232;
    box(left-55,bottom-14,110,64,{fill:"#fff"});
    box(right-55,bottom-14,110,64,{fill:"#fff"});
    label("Payload",left-55,bottom-11,110,14,C.muted);
    label("Approval proof",right-55,bottom-11,110,14,C.muted);
    if(step>0) tile("B",left,bottom+30,"new",animate&&step===1&&!stopped?[client,y]:null);
    if(step>=2) tile("✓",right,bottom+30,"proof",animate&&step===2&&!stopped?[left,bottom+30]:null);
    label(stopped?"Restart · Recovered state":step===3?"ACK delivered":"No ACK yet",0,171,w,15,step===3&&!stopped?C.blue:C.muted,true);
  }
  function drawCheckpoint(w,m,animate) {
    const left=w*.24,right=w*.76,base=w*.5,y=75,body=218;
    box(left-58,y-22,116,44);
    label(step===3?"Old view closed":"Old root",left-58,y-11,116,15,C.ink,true);
    box(right-58,y-22,116,44,{fill:step>0?C.bluePale:C.white});
    label(step>0?"New root":"No new root",right-58,y-11,116,15,C.ink,true);
    if(step<3) pipe([left,y+25,left,body-28],false);
    if(step>0) pipe([right,y+25,right,body-28],true);
    else pipe([base+15,177,right,body-28],false);
    tile("A",left,body,step===3?"proof":"old");
    tile("B",right,body,"new");
    label(step===3?"A reclaimable":"Committed A",left-80,body+24,160,14,C.muted);
    label("Persisted B",right-80,body+24,160,14,C.muted);
    if(step===0) label("OverlayWal",base-50,148,100,14,C.muted);
    if(step===2){label("Old read view",left-60,14,120,14,C.muted);label("New read view",right-60,14,120,14,C.blue);}
    if(animate&&step===1) tile("↗",right,y+24,"proof",[base,178]);
  }
  function drawOwners(w,m,animate) {
    const a=w*.24,b=w*.76,mid=w*.5, separate=placement==="split", independent=placement!=="one";
    tile("A",a,50,"old");tile(step===2?"A′":"B",b,50,"new");
    const left=independent?a:mid,right=independent&&step!==2?b:left;
    pipe([a,68,left,110]);pipe([b,68,right,110]);
    box(left-58,111,116,42);label("Micro-Store A",left-58,121,116,14,C.ink,true);
    if(independent) {box(b-58,111,116,42);label("Micro-Store B",b-58,121,116,14,C.ink,true);}
    const x=separate?a:mid;
    pipe([left,155,x,226]);
    if(independent&&step!==2) pipe([b,155,separate?b:mid+9,226]);
    ssd(x,269,separate?"SSD 1":"Shared SSD");
    if(separate) ssd(b,269,"SSD 2");
    if(animate&&step===1) tile("B",separate?b:mid+11,207,"new",[b,158]);
  }
  const story = [
    [{step:0},{step:1},{step:1,cut:true,title:"Power cut preserves A",text:"B lived only in RAM. Cutting power clears RAM and leaves committed A on SSD."},
     {step:0},{step:1},{step:2},{step:2,cut:true,title:"Synced B survives power cut",text:"Sync completed before the power cut, so SSD retains B."}],
    [{step:0},{step:1},{step:1,cut:true,title:"Crash with payload only · Recover A",text:"B reached disk, but without an approval proof recovery rolls back to A."},
     {step:0},{step:1},{step:2},{step:2,cut:true,title:"Crash before ACK · Recover B",text:"The approval proof is durable on disk. Even without a client ACK, restart recovers B."},
     {step:2},{step:3}],
    [{step:0},{step:1},{step:2},{step:3}],
    [{step:0,placement:"one"},{step:1,placement:"shared",title:"Separate owners, same SSD",text:"Splitting owners removes lock contention in software, but both still share one device queue."},
     {step:1,placement:"split",title:"Separate Micro-Stores, separate SSDs",text:"Each physical disk runs an isolated Micro-Store and WAL with independent device queues."},
     {step:2,placement:"split"}]
  ];
  function stop() {
    if(timer!==null) clearInterval(timer);
    timer=null;
  }
  function state() { return story[chapter][position]; }
  function render(animate=false) {
    const frame=state();
    step=frame.step;
    stopped=Boolean(frame.cut);
    placement=frame.placement??"one";
    const [title,description]=chapters[chapter].steps[step];
    $("step-title").textContent=frame.title??title;
    $("step-description").textContent=frame.text??description;
    $("progress").textContent=(position+1)+" / "+story[chapter].length;
    $("play").disabled=timer!==null;
    $("pause").disabled=timer===null;
    draw(animate);
  }
  function draw(motion=false) {
    const width=$("drawing").clientWidth||720, mobile=width<540;
    const logicalWidth=mobile?420:760, scale=width/logicalWidth;
    const logicalHeight=chapter===3?324:chapter===1?294:276;
    stage.size({width,height:Math.ceil(logicalHeight*scale)});
    layer.scale({x:scale,y:scale});
    for(const tween of tweens) tween.destroy();
    tweens=[];
    layer.destroyChildren();
    $("drawing").setAttribute("aria-label",chapters[chapter].title+". "+$("step-title").textContent+". "+$("step-description").textContent);
    [drawMemory,drawJournal,drawCheckpoint,drawOwners][chapter](logicalWidth,mobile,motion);
    layer.draw();
  }
  $("play").addEventListener("click",()=>{
    if(timer!==null) return;
    const last=story[chapter].length-1;
    if(position===last) position=0;
    timer=setInterval(()=>{
      position++;
      if(position===last) stop();
      render(true);
    },2100);
    render(false);
  });
  $("pause").addEventListener("click",()=>{ stop();render(false); });
  $("reset").addEventListener("click",()=>{ stop();position=0;render(false); });
  const requested=new URLSearchParams(location.search).get("scene");
  chapter=Math.max(0,chapters.findIndex(item=>item.key===requested));
  let priorWidth=0, priorHeight=0;
  new ResizeObserver(()=>{
    const width=$("drawing").clientWidth;
    if(width!==priorWidth){priorWidth=width;draw(false);}
    const height=Math.ceil(document.body.getBoundingClientRect().height);
    if(height!==priorHeight){priorHeight=height;if(parent!==window)parent.postMessage({type:"gamja-scene-height",height},location.origin);}
  }).observe(document.body);
  render(false);
})();
