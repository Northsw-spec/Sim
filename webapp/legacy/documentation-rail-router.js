/* Source-only orthogonal wire detours: shortest bounded rectilinear route.
   No topology inference, physics, packet state or permanent edge mutation. */
const margin=3;
const rounded=value=>Math.round(value*100)/100;
const intersects=(p,q,rect)=>p[0]===q[0]?
  p[0]>rect.x1&&p[0]<rect.x2&&Math.min(p[1],q[1])<rect.y2&&
    Math.max(p[1],q[1])>rect.y1:
  p[1]===q[1]&&p[1]>rect.y1&&p[1]<rect.y2&&
    Math.min(p[0],q[0])<rect.x2&&Math.max(p[0],q[0])>rect.x1;
const outward=point=>{
  const step=9;
  return [rounded(point.x+(point.side==='left'?-step:point.side==='right'?step:0)),
          rounded(point.y+(point.side==='top'?-step:point.side==='bottom'?step:0))];
};

/* Search only nearby node and zone obstacles and give every link the exact
   endpoint coordinate already determined by documentationGeometry. On larger
   graphs the cheap deterministic corridor router remains the safe fallback. */
export function routeAvoidingNodes(a,b,source,target,project,zoneBounds){
  if(project.nodes.length>120)return null;
  const start=outward(a),goal=outward(b);
  const nodeRects=project.nodes.map(n=>({id:n.id,kind:'node',
    x1:n.x-margin,x2:n.x+174+margin,
    y1:n.y-margin,y2:n.y+Math.max(68,68+Math.max(0,n.ports.length-6)*4)+margin}));
  const zoneRects=[...zoneBounds].filter(([id])=>id!==source.zoneId&&id!==target.zoneId)
    .map(([id,z])=>({id,kind:'zone',x1:z.minX-margin,x2:z.maxX+margin,
      y1:z.minY-margin,y2:z.maxY+margin}));
  let obstacles=[...nodeRects,...zoneRects];
  const window={x1:Math.min(start[0],goal[0])-260,x2:Math.max(start[0],goal[0])+260,
    y1:Math.min(start[1],goal[1])-260,y2:Math.max(start[1],goal[1])+260};
  obstacles=obstacles.filter(r=>r.x1<window.x2&&r.x2>window.x1&&
    r.y1<window.y2&&r.y2>window.y1);
  const X=new Set([start[0],goal[0]]),Y=new Set([start[1],goal[1]]);
  for(const r of obstacles){
    X.add(rounded(r.x1-11));X.add(rounded(r.x2+11));
    Y.add(rounded(r.y1-11));Y.add(rounded(r.y2+11));
  }
  const xs=[...X].sort((a,b)=>a-b),ys=[...Y].sort((a,b)=>a-b);
  const nx=xs.length,ny=ys.length;
  if(nx*ny>30000)return null;
  const startId=ys.indexOf(start[1])*nx+xs.indexOf(start[0]);
  const goalId=ys.indexOf(goal[1])*nx+xs.indexOf(goal[0]);
  if(startId<0||goalId<0)return null;
  const point=id=>[xs[id%nx],ys[Math.floor(id/nx)]];
  const visible=(u,v)=>!obstacles.some(rect=>intersects(u,v,rect));
  if(obstacles.some(r=>start[0]>r.x1&&start[0]<r.x2&&start[1]>r.y1&&start[1]<r.y2)||
    obstacles.some(r=>goal[0]>r.x1&&goal[0]<r.x2&&goal[1]>r.y1&&goal[1]<r.y2))return null;
  const cost=new Float64Array(nx*ny).fill(Infinity),prev=new Int32Array(nx*ny).fill(-1);
  // Binary min-heap. Deterministic tie ordering by grid ID.
  const heap=[];
  const push=(id,score)=>{
    const item={id,score};heap.push(item);let i=heap.length-1;
    while(i>0){const parent=Math.floor((i-1)/2);
      if(heap[parent].score<item.score||(heap[parent].score===item.score&&heap[parent].id<id))break;
      heap[i]=heap[parent];i=parent;
    }heap[i]=item;
  };
  const pop=()=>{
    const top=heap[0],last=heap.pop();if(!heap.length)return top;
    let i=0;
    while(2*i+1<heap.length){let c=2*i+1;
      if(c+1<heap.length&&(heap[c+1].score<heap[c].score||
        (heap[c+1].score===heap[c].score&&heap[c+1].id<heap[c].id)))c++;
      if(last.score<heap[c].score||(last.score===heap[c].score&&last.id<=heap[c].id))break;
      heap[i]=heap[c];i=c;
    }heap[i]=last;return top;
  };
  const manhattan=(x,y)=>Math.abs(x[0]-y[0])+Math.abs(x[1]-y[1]);
  cost[startId]=0;push(startId,manhattan(start,goal));
  let examined=0;
  while(heap.length&&examined++<60000){
    const item=pop(),id=item.id,u=point(id);
    if(item.score>cost[id]+manhattan(u,goal)+.01)continue;
    if(id===goalId)break;
    const x=id%nx,y=Math.floor(id/nx);
    for(const [xx,yy] of [[x-1,y],[x+1,y],[x,y-1],[x,y+1]]){
      if(xx<0||xx>=nx||yy<0||yy>=ny)continue;
      const vId=yy*nx+xx,v=point(vId);
      if(!visible(u,v))continue;
      const next=cost[id]+manhattan(u,v);
      if(next+1e-8<cost[vId]){
        cost[vId]=next;prev[vId]=id;push(vId,next+manhattan(v,goal));
      }
    }
  }
  if(!Number.isFinite(cost[goalId]))return null;
  const path=[];
  for(let id=goalId;id!==-1;id=prev[id]){path.push(point(id));
    if(path.length>nx*ny)return null;}
  path.reverse();
  const all=[[rounded(a.x),rounded(a.y)],...path,[rounded(b.x),rounded(b.y)]];
  const compact=[];
  for(const p of all){const prev=compact.at(-1);
    if(!prev||prev[0]!==p[0]||prev[1]!==p[1])compact.push(p);}
  // All candidate routes are rectilinear and cannot pass through other cards.
  for(let i=1;i<compact.length;i++)if(compact[i][0]!==compact[i-1][0]&&
    compact[i][1]!==compact[i-1][1])return null;
  return compact;
}
