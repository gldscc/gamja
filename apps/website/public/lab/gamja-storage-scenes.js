(() => {
  "use strict";
  const $ = id => document.getElementById(id);
  if (!window.Konva) {
    $("drawing").textContent = "2D 라이브러리를 불러오지 못했습니다. 페이지와 라이브러리가 같은 폴더인지 확인해 주세요.";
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
    { key:"memory", title:"RAM과 SSD", notes:"이 실험의 RAM 변경은 전원 차단 전까지 SSD로 writeback되지 않는 조건입니다. 실제로 성공한 일반 write는 지속 저장을 보장하지 않으며, 확인한 동기화 경계와 실패 모델이 중요합니다.", steps:[
      ["기존 값 A","SSD에 기존 값 A가 들어 있습니다. RAM의 작업 공간은 비어 있습니다."],
      ["새 값 B는 아직 RAM에","쓰기 요청을 받은 커널이 RAM에서 B를 관리합니다. 이 장면의 SSD에는 아직 A가 있습니다."],
      ["B를 장치에 내구화","동기화 완료 뒤에는 SSD에 B가 남습니다. 전원 차단 버튼으로 두 시점을 비교하세요."]
    ]},
    { key:"journal", title:"저널과 ACK", notes:"Files 저널을 사용하는 기존 파일의 정렬 덮어쓰기를 단순화한 모형입니다. 본문을 안정화한 뒤 별도 승인 증거를 내구화하고, 읽기 뷰를 반영한 뒤 응답합니다.", steps:[
      ["기본 인덱스가 가리키는 A","클라이언트는 A를 읽을 수 있습니다."],
      ["새 본문 B를 먼저 안정화","장치에 B가 남아도 승인 증거가 없다면 복구에서 새 값으로 선택하지 않습니다."],
      ["B의 승인 증거를 안정화","복구 근거가 생겼습니다. 이 시점에는 클라이언트가 아직 성공 응답을 받지 않았습니다."],
      ["읽기에 반영하고 ACK","B가 새 읽기에 보이고 성공 응답이 클라이언트에 도착합니다. 기본 인덱스는 아직 A를 가리킬 수 있습니다."]
    ]},
    { key:"checkpoint", title:"체크포인트와 오래된 읽기", notes:"COW는 바뀐 인덱스 페이지를 새로 쓰고 새 루트를 게시합니다. 감자의 직접 참조 경로를 모델링했습니다. 예전 복구 루트나 활성 읽기 뷰가 참조하는 공간은 재사용하면 안 됩니다.", steps:[
      ["현재 루트는 A를 가리킨다","이미 시작된 읽기는 이 루트를 고정합니다. B의 새 변경은 저널에 승인돼 있습니다."],
      ["새 인덱스를 만들고 루트를 게시한다","새 루트는 이미 영속화된 B 본문을 가리킵니다. 이 장면에서는 B를 새 위치에 복사하지 않습니다."],
      ["같은 순간, 두 읽기 뷰","이전 뷰는 A, 새 뷰는 B를 읽습니다. 오래된 참조와 복구에 필요한 루트가 남은 동안은 A의 공간을 회수하지 않습니다."],
      ["참조가 끝나면 회수할 수 있다","읽기와 복구 루트가 모두 A를 놓은 뒤에만 A를 회수 후보로 표시합니다."]
    ]},
    { key:"owners", title:"샤드와 물리 장치", notes:"S3 키 범위와 Block 오프셋으로 owner를 찾는 경로가 있습니다. 이 장은 독립된 변경의 배치 모형입니다. 실제 확장 배율이나 같은 장치의 병렬 동기화 성능을 재현하지 않습니다.", steps:[
      ["독립 쓰기 A와 B","서로 무관한 두 요청을 어느 승인 경로에서 처리할지 바꿔 보세요."],
      ["승인 순서와 장치 큐를 나눠 보기","서로 다른 owner라도 SSD가 같으면 장치 자원을 나눠 씁니다. 실제 SSD가 다르면 제출 경로도 나뉩니다."],
      ["같은 객체의 다음 쓰기","같은 객체의 버전·조건부 쓰기를 확정하는 권한은 해당 owner에 남습니다. 장치 수를 늘려도 이 순서 관계는 유지합니다."]
    ]}
  ];

  function box(x,y,w,h,options={}) { const n=new K.Rect({x,y,width:w,height:h,cornerRadius:8,fill:C.white,stroke:C.line,strokeWidth:1,...options});layer.add(n);return n; }
  function label(text,x,y,width,size=16,fill=C.ink,bold=false) {
    const n=new K.Text({x,y,width,text,align:"center",fontFamily:"Apple SD Gothic Neo, Arial, sans-serif",fontSize:size,fontStyle:bold?"bold":"normal",fill,verticalAlign:"middle",lineHeight:1.3});layer.add(n);return n;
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
    label("RAM",x-74,y-57,148,17,C.ink,true);
  }
  function ssd(x,y,name="SSD") {
    box(x-69,y-37,138,76,{fill:C.board,cornerRadius:7});
    for(let i=0;i<3;i++) box(x-57+i*30,y-18,23,25,{fill:"#445750",stroke:"#445750",cornerRadius:3});
    box(x+39,y-15,19,28,{fill:"#66746c",stroke:"#66746c",cornerRadius:2});
    layer.add(new K.Circle({x:x+55,y:y+23,radius:3,fill:"#86704f"}));
    label(name,x-75,y-67,150,17,C.ink,true);
  }
  function computer(x,y) {
    box(x-59,y-37,118,70,{fill:"#394440",stroke:"#394440",cornerRadius:6});
    box(x-52,y-30,104,53,{fill:"#edf3f0",stroke:"#edf3f0",cornerRadius:3});
    box(x-5,y+31,10,13,{fill:C.line,stroke:C.line,cornerRadius:0});
    box(x-23,y+43,46,5,{fill:C.line,stroke:C.line,cornerRadius:1});
    label("클라이언트",x-63,y-65,126,15,C.ink,true);
  }
  function drawMemory(w,m,animate) {
    const x1=w*.25,x2=w*.75,y=119;
    ram(x1,y);ssd(x2,y);
    if (!stopped) pipe([x1+78,y,x2-78,y],step===2);
    if (step>0&&!stopped) tile("B",x1,y+65,"new");
    tile(step===2?"B":"A",x2,y+65,step===2?"new":"old",animate&&step===2&&!stopped?[x1,y+65]:null);
    label(stopped?"전원 차단 · RAM 비움":"휘발성",x1-80,y+99,160,m?14:16,C.muted);
    label("전원 차단 후에도 유지",x2-82,y+99,164,m?13:15,C.muted);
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
    label("본문",left-55,bottom-11,110,14,C.muted);
    label("승인 증거",right-55,bottom-11,110,14,C.muted);
    if(step>0) tile("B",left,bottom+30,"new",animate&&step===1&&!stopped?[client,y]:null);
    if(step>=2) tile("✓",right,bottom+30,"proof",animate&&step===2&&!stopped?[left,bottom+30]:null);
    label(stopped?"재시작 · 복구 결과":step===3?"성공 응답 도착":"성공 응답 없음",0,171,w,16,step===3&&!stopped?C.blue:C.muted,true);
  }
  function drawCheckpoint(w,m,animate) {
    const left=w*.24,right=w*.76,base=w*.5,y=75,body=218;
    box(left-53,y-22,106,44);
    label(step===3?"이전 뷰 종료":"이전 루트",left-55,y-11,110,16,C.ink,true);
    box(right-53,y-22,106,44,{fill:step>0?C.bluePale:C.white});
    label(step>0?"새 루트":"새 루트 없음",right-58,y-11,116,16,C.ink,true);
    if(step<3) pipe([left,y+25,left,body-28],false);
    if(step>0) pipe([right,y+25,right,body-28],true);
    else pipe([base+15,177,right,body-28],false);
    tile("A",left,body,step===3?"proof":"old");
    tile("B",right,body,"new");
    label(step===3?"A 회수 후보":"기존 본문 A",left-80,body+24,160,14,C.muted);
    label("기록된 본문 B",right-80,body+24,160,14,C.muted);
    if(step===0) label("저널",base-42,148,84,14,C.muted);
    if(step===2){label("기존 읽기",left-58,14,116,14,C.muted);label("새 읽기",right-58,14,116,14,C.blue);}
    if(animate&&step===1) tile("↗",right,y+24,"proof",[base,178]);
  }
  function drawOwners(w,m,animate) {
    const a=w*.24,b=w*.76,mid=w*.5, separate=placement==="split", independent=placement!=="one";
    tile("A",a,50,"old");tile(step===2?"A′":"B",b,50,"new");
    const left=independent?a:mid,right=independent&&step!==2?b:left;
    pipe([a,68,left,110]);pipe([b,68,right,110]);
    box(left-54,111,108,42);label("Owner A",left-54,121,108,15,C.ink,true);
    if(independent) {box(b-54,111,108,42);label("Owner B",b-54,121,108,15,C.ink,true);}
    const x=separate?a:mid;
    pipe([left,155,x,226]);
    if(independent&&step!==2) pipe([b,155,separate?b:mid+9,226]);
    ssd(x,269,separate?"SSD 1":"공용 SSD");
    if(separate) ssd(b,269,"SSD 2");
    if(animate&&step===1) tile("B",separate?b:mid+11,207,"new",[b,158]);
  }
  const story = [
    [{step:0},{step:1},{step:1,cut:true,title:"전원을 끄면 A가 남습니다",text:"B는 아직 RAM에만 있었습니다. 전원을 끄면 RAM이 비고 SSD의 A가 유지됩니다."},
     {step:0},{step:1},{step:2},{step:2,cut:true,title:"확정한 값 B는 전원을 꺼도 남습니다",text:"동기화가 끝난 뒤 전원이 끊겼으므로 SSD에 B가 남습니다."}],
    [{step:0},{step:1},{step:1,cut:true,title:"본문만 남긴 채 종료 · A 복구",text:"새 본문 B가 디스크에 있어도 승인 증거가 없습니다. 복구는 A를 유지합니다."},
     {step:0},{step:1},{step:2},{step:2,cut:true,title:"응답 전 종료 · B 복구",text:"승인 증거가 이미 영속화됐습니다. 성공 응답이 도착하지 않았어도, 다시 열면 B를 복구할 수 있습니다."},
     {step:2},{step:3}],
    [{step:0},{step:1},{step:2},{step:3}],
    [{step:0,placement:"one"},{step:1,placement:"shared",title:"Owner는 다르지만 같은 SSD",text:"승인 경로를 나눠도 같은 장치의 처리 능력은 함께 사용합니다."},
     {step:1,placement:"split",title:"다른 Owner, 다른 SSD",text:"독립 요청이 별도 장치에서 진행합니다. 이 모형은 확장 배율을 나타내지 않습니다."},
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
