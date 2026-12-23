"use strict";
const el = id => document.getElementById(id);
let identity = null, events = null, cursor = 0, busy = false, pending = false;
const notice = text => { el("notice").textContent = text; };
async function api(path, body) {
  const opts = {headers: {"Accept":"application/json"}};
  if (body !== undefined) {
    opts.method="POST";
    opts.headers["Content-Type"]="application/json";
    if (identity) opts.headers["X-CSRF-Token"]=identity.csrf;
    opts.body=JSON.stringify(body);
  }
  const stats=await fetch(path,opts);
  const result=await stats.json();
  if (!stats.ok) {
    const e=new Error(result.error || "Request failed");
    e.status=stats.status;
    throw e;
  }
  return result;
}
function node(type,text) {
  const n=document.createElement(type);
  if (text !== undefined) n.textContent=text;
  return n;
}
function sectionInput(label,kind,val,max) {
  const l=node("label",label);
  const i=node(kind);
  i.value=val;
  if (max) i.maxLength=max;
  l.append(i);
  return [l,i];
}
function button(text,type="submit") {
  const b=node("button",text); b.type=type; return b;
}
function show(task) {
  const li=node("li");
  li.className="task";
  li.append(node("h3",task.title),node("p",task.description),node("p","State: "+task.state));
  if (task.attachments.length) {
    const list=node("ul");
    for (const file of task.attachments) {
      const row=node("li"), link=node("a",file.name);
      link.href="/api/tasks/"+task.id+"/attachments/"+file.id;
      link.download=file.name;
      row.append(link);
      list.append(row);
    }
    li.append(list);
  }
  if (identity.role==="viewer") return li;
  const form=node("form");
  const [titleL,title]=sectionInput("Task title","input",task.title,96);
  const [descL,desc]=sectionInput("Description","textarea",task.description,500);
  const [statusL,status]=sectionInput("Task state","select",task.state);
  for (const state of ["pending","in-progress","done"]) {
    const opt=node("option",state); opt.value=state; status.append(opt);
  }
  status.value=task.state;
  const remove=button("Delete task","button");
  title.required=true;
  form.append(titleL,descL,statusL,button("Save changes"),remove);
  form.addEventListener("submit",e=>{ e.preventDefault(); mutate("/api/tasks/"+task.id,
      {title:title.value.trim(),description:desc.value,state:status.value,rev:task.rev},"Task updated."); });
  remove.addEventListener("click",()=>mutate("/api/tasks/"+task.id+"/delete",{rev:task.rev},"Task deleted."));
  const uploader=node("form");
  uploader.className="upload";
  const uploadLabel=node("label","Text attachment");
  const file=node("input"); file.type="file"; file.accept=".txt,text/plain"; file.required=true;
  uploadLabel.append(file);
  uploader.append(uploadLabel,button("Attach file"));
  uploader.addEventListener("submit",async e=>{
    e.preventDefault();
    const choice=file.files[0];
    if (!choice || choice.size>32768) return notice("Choose a text file of 32 KiB or less.");
    try {
      await mutate("/api/tasks/"+task.id+"/attachments",{name:choice.name,text:await choice.text(),rev:task.rev},"Attachment saved.");
    } catch (error) { notice(error.message); }
  });
  li.append(form,uploader);
  return li;
}
async function refresh() {
  if (!identity) return;
  if (busy) { pending=true; return; }
  const snap=await api("/api/tasks");
  cursor=Math.max(cursor,snap.cursor);
  el("tasks").replaceChildren(...snap.tasks.map(show));
  if (identity.role==="admin") {
    const view=await api("/api/admin");
    el("stats").textContent=view.tasks+" tasks, "+view.attachments+" attachments";
    el("notifications").replaceChildren(...view.notifications.map(n=>node("li",n.owner+" · "+n.kind)));
  }
}
function stream() {
  if (events) events.close();
  events=new EventSource("/api/events?since="+cursor);
  events.onmessage=e=>{
    cursor=Math.max(cursor,Number(e.lastEventId));
    refresh().catch(err=>{ if (err.status===401) reset(); else notice(err.message); });
  };
}
function reset() {
  if (events) events.close();
  events=null; identity=null; cursor=0;
  el("desk").hidden=true; el("login-panel").hidden=false;
  el("tasks").replaceChildren();
  el("login").elements.user.focus();
}
async function enter(data) {
  identity=data;
  el("login-panel").hidden=true;
  el("desk").hidden=false;
  el("create").hidden=data.role==="viewer";
  el("admin").hidden=data.role!=="admin";
  el("user").textContent=data.user+" ("+data.role+")";
  await refresh();
  stream();
}
async function mutate(path,payload,ok) {
  if (busy) return;
  busy=true;
  try { await api(path,payload); notice(ok); }
  catch (err) { if (err.status===401) reset(); notice(err.message); }
  finally {
    busy=false; pending=false;
    await refresh().catch(err=>notice(err.message));
  }
}
el("login").addEventListener("submit",async e=>{
  e.preventDefault();
  const form=e.currentTarget;
  try { const data=await api("/api/login",{user:form.elements.user.value,password:form.elements.password.value}); form.reset();
    await enter(data); notice("Signed in."); }
  catch (err) { notice(err.message); }
});
el("create").addEventListener("submit",async e=>{
  e.preventDefault();
  const form=e.currentTarget;
  const body={title:form.elements.title.value.trim(),description:form.elements.description.value,state:"pending"};
  await mutate("/api/tasks",body,"Task created.");
  form.reset();
});
el("logout").addEventListener("click",async ()=>{
  try { await api("/api/logout",{}); reset(); notice("Signed out."); }
  catch (err) { if (err.status===401) reset(); notice(err.message); }
});
api("/api/me").then(enter).catch(err=>{ if (err.status!==401) notice(err.message); });
