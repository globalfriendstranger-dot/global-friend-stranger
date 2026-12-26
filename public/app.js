const $ = id => document.getElementById(id);
let token = localStorage.getItem("gfs_token"), socket = null, currentPeer = null, countries = [];
let randomMessages = [], pendingRandomReply = null, randomReactionPicker = null;
function showMessage(text, isError=false) { $("msg").textContent=text||""; $("msg").classList.toggle("error",isError); }
function authHeaders(){return {"Content-Type":"application/json","Authorization":"Bearer "+token};}
async function api(url,body){const r=await fetch(url,{method:body?"POST":"GET",headers:authHeaders(),body:body?JSON.stringify(body):undefined});const d=await r.json();if(!r.ok)throw Error(d.error||"Request failed");return d;}
async function apiMethod(url,method="GET",body){
  const r=await fetch(url,{method,headers:authHeaders(),body:body?JSON.stringify(body):undefined});
  const d=await r.json();
  if(!r.ok)throw Error(d.error||"Request failed");
  return d;
}
function tab(sign){$("login").classList.toggle("hidden",sign);$("signup").classList.toggle("hidden",!sign);$("forgotPassword").classList.add("hidden");$("showLogin").classList.toggle("active",!sign);$("showSignup").classList.toggle("active",sign);showMessage("");}
$("showLogin").onclick=()=>tab(false);$("showSignup").onclick=()=>{$("login").classList.add("hidden");$("signup").classList.add("hidden");$("forgotPassword").classList.add("hidden");$("trustGate").classList.remove("hidden");$("showLogin").classList.remove("active");$("showSignup").classList.add("active");showMessage("");};$("trustAgree").onclick=()=>{$("trustGate").classList.add("hidden");tab(true);};$("trustBack").onclick=()=>{$("trustGate").classList.add("hidden");tab(false);};
$("showForgot").onclick=()=>{$("login").classList.add("hidden");$("signup").classList.add("hidden");$("forgotPassword").classList.remove("hidden");$("showLogin").classList.remove("active");$("showSignup").classList.remove("active");$("resetEmail").value=$("le").value;showMessage("");};
$("backToLogin").onclick=()=>tab(false);
$("requestResetCode").onclick=async()=>{try{const email=$("resetEmail").value.trim();if(!email)throw Error("Enter your email address.");const r=await fetch("/api/auth/forgot-password",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({email})});const d=await r.json();if(!r.ok)throw Error(d.error||"Could not request reset code.");showMessage(d.message||"If an account exists for this email, a reset code has been sent.");}catch(e){showMessage(e.message,true);}};
$("forgotPassword").onsubmit=async e=>{e.preventDefault();try{const email=$("resetEmail").value.trim(),code=$("resetCode").value.trim(),password=$("resetPassword").value;if(password!==$("resetPassword2").value)throw Error("Passwords do not match.");if(password.length<8||!/[A-Za-z]/.test(password)||!/[0-9]/.test(password)||!/[^A-Za-z0-9]/.test(password))throw Error("Password needs 8+ characters, a letter, a number and a special character.");const r=await fetch("/api/auth/reset-password",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({email,code,password})});const d=await r.json();if(!r.ok)throw Error(d.error||"Password reset failed.");$("lp").value="";$("le").value=email;$("resetCode").value="";$("resetPassword").value="";$("resetPassword2").value="";tab(false);showMessage(d.message||"Password reset successful. Please log in.");}catch(e){showMessage(e.message,true);}};
function flag(code){return code?String.fromCodePoint(...code.toUpperCase().split("").map(ch=>127397+ch.charCodeAt(0))):"🌐";}
async function loadCountries(){
  try {
    const r=await fetch("/api/countries");
    const d=await r.json();
    countries=d.countries||[];
  } catch { countries=[]; }

  const countrySelect=$("country"), dialSelect=$("dialCode"), filter=$("filterCountry");
  const countrySearch=$("countrySearch"), dialSearch=$("dialSearch"), filterSearch=$("filterSearch");
  const selected={country:"",dial:"+880",filter:"All Countries"};

  function render(){
    const countryTerm=(countrySearch.value||"").trim().toLowerCase();
    const dialTerm=(dialSearch.value||"").trim().toLowerCase();
    const filterTerm=(filterSearch.value||"").trim().toLowerCase();

    countrySelect.replaceChildren(new Option("Select your country",""));
    filter.replaceChildren(new Option("All Countries","All Countries"));
    dialSelect.replaceChildren(new Option("Code",""));

    countries.filter(c=>c.name.toLowerCase().includes(countryTerm))
      .forEach(c=>countrySelect.add(new Option(c.name,c.name)));

    countries.filter(c=>c.name.toLowerCase().includes(filterTerm))
      .forEach(c=>filter.add(new Option(c.name,c.name)));

    countries.filter(c=>c.dialCode && (
      c.name.toLowerCase().includes(dialTerm) ||
      String(c.dialCode).toLowerCase().includes(dialTerm) ||
      ("+"+String(c.dialCode).replace(/^\+/,"")).includes(dialTerm)
    )).forEach(c=>{
      const code="+"+String(c.dialCode).replace(/^\+/,"");
      dialSelect.add(new Option(`${c.flag||flag(c.code)} ${c.name} (${code})`,code));
    });

    if([...countrySelect.options].some(o=>o.value===selected.country)) countrySelect.value=selected.country;
    if([...filter.options].some(o=>o.value===selected.filter)) filter.value=selected.filter;
    if([...dialSelect.options].some(o=>o.value===selected.dial)) dialSelect.value=selected.dial;
  }

  const bd=countries.find(c=>c.code==="BD");
  selected.country=bd?.name||"";
  selected.dial=bd?.dialCode ? "+"+String(bd.dialCode).replace(/^\+/,"") : "";
  selected.filter="All Countries";
  countrySelect.onchange=()=>selected.country=countrySelect.value;
  filter.onchange=()=>selected.filter=filter.value;
  dialSelect.onchange=()=>selected.dial=dialSelect.value;
  countrySearch.oninput=render;
  dialSearch.oninput=render;
  filterSearch.oninput=render;
  render();
}
loadCountries();
$("birthDate").max=new Date().toISOString().slice(0,10);
$("emailOtp").onclick=async()=>{try{const email=$("email").value.trim();if(!email)throw Error("Enter your email first.");const r=await fetch("/api/auth/request-email-otp",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({email})});const d=await r.json();if(!r.ok)throw Error(d.error);showMessage(d.message);}catch(e){showMessage(e.message,true);}};
$("login").onsubmit=async e=>{e.preventDefault();try{const r=await fetch("/api/auth/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({email:$("le").value,password:$("lp").value})});const d=await r.json();if(!r.ok)throw Error(d.error);token=d.token;localStorage.setItem("gfs_token",token);await enter(d.user);}catch(e){showMessage(e.message,true);}};
$("signup").onsubmit=async e=>{e.preventDefault();try{
  const password=$("pw").value;
  if(password!==$("pw2").value)throw Error("Passwords do not match.");
  if(password.length<8||!/[A-Za-z]/.test(password)||!/[0-9]/.test(password)||!/[^A-Za-z0-9]/.test(password))throw Error("Password needs 8+ characters, a letter, a number and a special character.");
  const dial=$("dialCode").value, national=$("phone").value.replace(/[\s()-]/g,"").replace(/^0+/,"");
  if(!dial||!national)throw Error("Select a country code and enter your phone number.");
  const d=await fetch("/api/auth/register",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({fullName:$("name").value,country:$("country").value,gender:$("gender").value,birthDate:$("birthDate").value,email:$("email").value,phone:dial+national,password,emailOtp:$("eo").value})}).then(async r=>{const j=await r.json();if(!r.ok)throw Error(j.error);return j;});
  token=d.token;localStorage.setItem("gfs_token",token);await enter(d.user);
}catch(e){showMessage(e.message,true);}};
async function enter(user){
  $("auth").classList.add("hidden");
  $("app").classList.remove("hidden");
  $("logout").classList.remove("hidden");
  $("welcome").textContent=`Welcome, ${user.name}`;
  $("uid").textContent=`Your User ID: ${user.userId}`;
  $("profileId").textContent=user.userId;
  $("profileName").textContent=user.name;
  $("profileCountry").textContent=user.country;

  let adminButton = $("adminNavButton");
  try {
    const me = await api("/api/me");
    if (me.isAdmin) {
      if (!adminButton) {
        adminButton = document.createElement("button");
        adminButton.id = "adminNavButton";
        adminButton.className = "nav-item";
        adminButton.dataset.view = "admin";
        adminButton.textContent = "Admin Panel";
        document.querySelector(".nav-pills").append(adminButton);
        adminButton.onclick = () => {
          setView("admin");
          loadAdminPanel();
        };
      }
      adminButton.classList.remove("hidden");
    } else if (adminButton) {
      adminButton.classList.add("hidden");
    }
  } catch(e) {
    console.error("Admin verification failed:",e.message);
    if (adminButton) adminButton.classList.add("hidden");
  }

  connect();
  loadFriends();
  loadFriendRequests();
}
async function loadProfile(){try{const d=await api("/api/profile/me");const p=d.profile;$("profileId").textContent=p.userId;$("profileName").textContent=p.name;$("profileCountry").textContent=p.country;$("profileGender").textContent=p.gender;$("profileDob").textContent=p.birthDate;$("profileEmail").textContent=p.email;$("profilePhone").textContent=p.phone;$("profileFriendCount").textContent=p.friendCount;$("profileBio").value=p.bio||"";}catch(e){$("profileMessage").textContent=e.message;}}
$("saveBioBtn").onclick=async()=>{try{const d=await apiMethod("/api/profile/bio","PATCH",{bio:$("profileBio").value});$("profileMessage").textContent="Bio saved successfully!";$("profileBio").value=d.bio;}catch(e){$("profileMessage").textContent=e.message;}};
function showRandomReply(){let bar=$("randomReplyPreview");if(!bar){bar=document.createElement("div");bar.id="randomReplyPreview";bar.className="gfs-reply-preview";const row=$("message").parentElement;row.parentElement.insertBefore(bar,row);}bar.replaceChildren();if(!pendingRandomReply){bar.classList.add("hidden");return;}bar.classList.remove("hidden");const label=document.createElement("span");label.textContent="Replying to: "+pendingRandomReply.text.slice(0,80);const cancel=document.createElement("button");cancel.textContent="Cancel";cancel.onclick=()=>{pendingRandomReply=null;showRandomReply();};bar.append(label,cancel);}
function renderRandomMessages(){const box=$("messages");box.replaceChildren();randomMessages.forEach(m=>{const bubble=document.createElement("div");bubble.className="bubble"+(m.mine?" mine":"");if(m.replyTo){const q=document.createElement("div");q.className="gfs-reply-quote";q.textContent="↩ "+m.replyTo.from+": "+m.replyTo.text;bubble.append(q);}const body=document.createElement("div");body.textContent=(m.mine?"You: ":"Stranger: ")+m.text;bubble.append(body);const actions=document.createElement("div");actions.className="gfs-message-actions";const reply=document.createElement("button");reply.textContent="↩ Reply";reply.onclick=()=>{pendingRandomReply={id:m.id,text:m.text};showRandomReply();$("message").focus();};actions.append(reply);const picker=document.createElement("div");picker.className="gfs-reaction-picker hidden";["❤️","🥰","🤣","😮","🥺","👍","😡"].forEach(emoji=>{const b=document.createElement("button");b.textContent=emoji;b.onclick=()=>{socket.emit("stranger-reaction",{messageId:m.id,emoji});picker.classList.add("hidden");};picker.append(b);});let timer;bubble.addEventListener("pointerdown",()=>{timer=setTimeout(()=>picker.classList.remove("hidden"),450);});["pointerup","pointerleave","pointercancel"].forEach(ev=>bubble.addEventListener(ev,()=>clearTimeout(timer)));actions.append(picker);const reactions=document.createElement("div");reactions.className="gfs-message-reactions";(m.reactions||[]).forEach(r=>{const b=document.createElement("button");b.textContent=r.emoji+" "+r.count;reactions.append(b);});actions.append(reactions);bubble.append(actions);box.append(bubble);});box.scrollTop=box.scrollHeight;}
function connect(){socket=io({auth:{token}});socket.on("connect_error",e=>{$("chatStatus").textContent="Connection problem: "+e.message;});
socket.on("waiting",d=>{$("chatStatus").textContent=d.message;currentPeer=null;$("peerCard").classList.add("hidden");});
socket.on("matched",d=>{randomMessages=[];pendingRandomReply=null;showRandomReply();renderRandomMessages();currentPeer=d.peer;$("chatStatus").textContent="Connected — say hello!";$("peerName").textContent=d.peer.username||d.peer.userId;$("peerCountry").textContent=d.peer.country;$("peerCard").classList.remove("hidden");updateFriendButton();});
socket.on("stranger-message",d=>{randomMessages.push({...d,mine:false});renderRandomMessages();});socket.on("stranger-message-sent",d=>{randomMessages.push({...d,mine:true});pendingRandomReply=null;showRandomReply();renderRandomMessages();});socket.on("stranger-reaction",d=>{const m=randomMessages.find(x=>x.id===d.messageId);if(!m)return;m.reactions=m.reactions||[];m.reactionUsers=m.reactionUsers||{};m.reactionUsers[d.from]=d.emoji;const counts={};Object.values(m.reactionUsers).forEach(emoji=>counts[emoji]=(counts[emoji]||0)+1);m.reactions=Object.entries(counts).map(([emoji,count])=>({emoji,count}));renderRandomMessages();});
socket.on("chat-ended",d=>{$("chatStatus").textContent=d.message;$("peerCard").classList.add("hidden");currentPeer=null;randomMessages=[];pendingRandomReply=null;showRandomReply();renderRandomMessages();});}
function setView(view){document.querySelectorAll(".view").forEach(x=>x.classList.add("hidden"));$(view+"View").classList.remove("hidden");document.querySelectorAll(".nav-item").forEach(x=>x.classList.toggle("active",x.dataset.view===view));}
document.querySelectorAll(".nav-item").forEach(b=>b.onclick=()=>{
  setView(b.dataset.view);
  if(b.dataset.view==="friends")loadFriends();
  if(b.dataset.view==="profile")loadProfile();
  if(b.dataset.view==="notifications")loadFriendRequests();
});
function findFriend(){if(!socket||!socket.connected){showMessage("Please log in again.",true);return;}setView("find");randomMessages=[];pendingRandomReply=null;showRandomReply();renderRandomMessages();$("peerCard").classList.add("hidden");currentPeer=null;socket.emit("join-random",{country:$("filterCountry").value||"All Countries"});}
$("homeFind").onclick=findFriend;$("find").onclick=findFriend;
$("send").onclick=()=>{const t=$("message").value.trim();if(t&&socket){socket.emit("stranger-message",{text:t,replyToId:pendingRandomReply?.id||null});$("message").value="";}};
$("message").onkeydown=e=>{if(e.key==="Enter")$("send").click();};
$("next").onclick=()=>{if(!socket)return;randomMessages=[];pendingRandomReply=null;showRandomReply();renderRandomMessages();$("chatStatus").textContent="Finding another friend…";$("peerCard").classList.add("hidden");currentPeer=null;socket.emit("next-stranger",{country:$("filterCountry").value||"All Countries"});};
$("end").onclick=()=>{socket?.emit("end-chat");randomMessages=[];pendingRandomReply=null;showRandomReply();renderRandomMessages();$("chatStatus").textContent="Chat ended. Tap Find Friend when you are ready.";$("peerCard").classList.add("hidden");currentPeer=null;};

async function updateFriendButton(){
  const button=$("addFriend");
  if(!currentPeer){button.textContent="＋ Add Friend";button.disabled=true;return;}
  button.disabled=true;
  try{
    const d=await api("/api/friends/status/"+encodeURIComponent(currentPeer.userId));
    if(d.status==="friends"){button.textContent="Friends ✓";button.dataset.state="friends";}
    else if(d.status==="pending"){button.textContent="Pending · Cancel";button.dataset.state="pending";}
    else if(d.status==="incoming"){button.textContent="Request received";button.dataset.state="incoming";}
    else{button.textContent="＋ Add Friend";button.dataset.state="none";}
  }catch(e){button.textContent="＋ Add Friend";button.dataset.state="none";}
  button.disabled=false;
}
$("addFriend").onclick=async()=>{
  if(!currentPeer)return;
  const button=$("addFriend"),state=button.dataset.state||"none";
  button.disabled=true;
  try{
    if(state==="pending"){
      await apiMethod("/api/friends/request/"+encodeURIComponent(currentPeer.userId),"DELETE");
      $("chatStatus").textContent="Friend request cancelled.";
    }else if(state==="none"){
      await api("/api/friends/request",{userId:currentPeer.userId});
      $("chatStatus").textContent="Friend request sent.";
    }else if(state==="incoming"){
      $("chatStatus").textContent="Open Notifications to accept or reject this request.";
    }
    await updateFriendButton();
  }catch(e){$("chatStatus").textContent=e.message;button.disabled=false;}
};

$("gfsSearchBtn").onclick=async()=>{const code=$("gfsSearchInput").value.trim().toUpperCase();const box=$("gfsSearchResult");box.replaceChildren();if(!code){box.textContent="Enter a GFS ID.";return;}try{const d=await api("/api/users/search/"+encodeURIComponent(code));const u=d.user;const card=document.createElement("div");card.className="friend-item";const title=document.createElement("b");title.textContent=u.userId;const details=document.createElement("p");details.textContent=u.country+(u.isFriend?" · "+(u.name||"")+(u.bio?" · Bio: "+u.bio:""):"");card.append(title,details);if(!u.isFriend){const btn=document.createElement("button");btn.textContent="＋ Add Friend";btn.onclick=async()=>{btn.disabled=true;try{const s=await api("/api/friends/status/"+encodeURIComponent(u.userId));if(s.status==="none"){await api("/api/friends/request",{userId:u.userId});btn.textContent="Request sent";}else if(s.status==="pending"){btn.textContent="Request already sent";}else if(s.status==="incoming"){btn.textContent="Check Notifications";}else{btn.textContent="Friends ✓";}}catch(e){btn.textContent=e.message;btn.disabled=false;}};card.append(btn);}box.append(card);}catch(e){box.textContent=e.message;}};$("gfsSearchInput").onkeydown=e=>{if(e.key==="Enter")$("gfsSearchBtn").click();};
$("logout").onclick=()=>{localStorage.removeItem("gfs_token");location.reload();};
if(token){api("/api/me").then(d=>enter(d.user)).catch(()=>{localStorage.removeItem("gfs_token");token=null;});}

document.querySelectorAll(".password-toggle").forEach(button=>{
  button.addEventListener("click",()=>{
    const input=$(button.dataset.target);
    const showing=input.type==="password";
    input.type=showing?"text":"password";
    button.textContent=showing?"🙈":"👁";
    button.setAttribute("aria-label",showing?"Hide password":"Show password");
  });
});

// Load accepted friends
async function loadFriends(){
  try{
    const d=await api("/api/friends");
    const box=$("friendList");
    box.replaceChildren();
    if(!d.friends.length){
      box.textContent="No friends yet.";
      return;
    }
    d.friends.forEach(friend=>{
      const item=document.createElement("div");
      item.className="friend-item";
      const title=document.createElement("b");
      title.textContent=friend.nickname||friend.name||friend.username;
      const details=document.createElement("small");
      details.textContent=friend.userId+" · "+friend.country+(friend.bio?" · Bio: "+friend.bio:"");
      const edit=document.createElement("button");
      edit.textContent="Edit nickname";
      edit.onclick=async()=>{
        const value=prompt("Enter a private nickname (max 30 characters):",friend.nickname||"");
        if(value===null)return;
        if(!value.trim()){
          showMessage("Nickname cannot be empty.",true);
          return;
        }
        try{
          await api("/api/friends/nickname",{userId:friend.userId,nickname:value.trim()});
          loadFriends();
        }catch(e){showMessage(e.message,true);}
      };
      const remove=document.createElement("button");
      remove.textContent="Remove nickname";
      remove.onclick=async()=>{
        if(!confirm("Remove your private nickname?"))return;
        try{
          const r=await fetch("/api/friends/nickname/"+encodeURIComponent(friend.userId),{
            method:"DELETE",headers:authHeaders()
          });
          const result=await r.json();
          if(!r.ok)throw Error(result.error);
          loadFriends();
        }catch(e){showMessage(e.message,true);}
      };
      item.append(title,details,edit,remove);
      box.append(item);
    });
  }catch(e){showMessage(e.message,true);}
}

// Load incoming friend requests
async function loadFriendRequests(){
  try{
    const d=await api("/api/friends/requests");
    const box=$("requestList");
    box.replaceChildren();
    if(!d.requests.length){
      box.textContent="No new notifications.";
      return;
    }
    d.requests.forEach(request=>{
      const item=document.createElement("div");
      item.className="friend-item";
      const title=document.createElement("b");
      title.textContent=request.user_code;
      const details=document.createElement("small");
      details.textContent=request.country;
      const accept=document.createElement("button");
      accept.textContent="Accept";
      accept.onclick=()=>respondFriend(request.id,"accept");
      const reject=document.createElement("button");
      reject.textContent="Reject";
      reject.onclick=()=>respondFriend(request.id,"reject");
      item.append(title,details,accept,reject);
      box.append(item);
    });
  }catch(e){showMessage(e.message,true);}
}

async function respondFriend(requestId,action){
  try{
    await api("/api/friends/respond",{requestId,action});
    await loadFriendRequests();
    await loadFriends();
  }catch(e){showMessage(e.message,true);}
}



// ===== Private Friend Chat and independent personal themes =====
let activeFriendChat = null;
let pendingFriendReply = null;

async function openFriendChat(friend) {
  activeFriendChat = friend;
  $("friendChatTitle").textContent = friend.nickname || friend.name || friend.userId;
  $("friendChatCountry").textContent = friend.userId + " · " + friend.country;
  $("friendChatMessages").replaceChildren();
  setView("friendChat");
  const key = "gfs_friend_theme_" + friend.userId;
  const savedTheme = localStorage.getItem(key) || "default";
  $("friendChatTheme").value = savedTheme;
  applyFriendTheme(savedTheme);
  await loadFriendMessages();
}

function applyFriendTheme(theme) {
  const box = $("friendChatView");
  ["theme-neon-cyber","theme-nature-green","theme-love-pink",
   "theme-gold-royal","theme-ocean-blue","theme-galaxy-purple"]
    .forEach(c => box.classList.remove(c));
  if (theme !== "default") box.classList.add("theme-" + theme);
}

$("friendChatTheme").onchange = () => {
  if (!activeFriendChat) return;
  const theme = $("friendChatTheme").value;
  localStorage.setItem("gfs_friend_theme_" + activeFriendChat.userId, theme);
  applyFriendTheme(theme);
};

function showFriendReply(){let bar=$("friendReplyPreview");if(!bar){bar=document.createElement("div");bar.id="friendReplyPreview";bar.className="gfs-reply-preview";const row=$("friendChatInput").parentElement;row.parentElement.insertBefore(bar,row);}bar.replaceChildren();if(!pendingFriendReply){bar.classList.add("hidden");return;}bar.classList.remove("hidden");const label=document.createElement("span");label.textContent="Replying to: "+pendingFriendReply.body.slice(0,80);const cancel=document.createElement("button");cancel.textContent="Cancel";cancel.onclick=()=>{pendingFriendReply=null;showFriendReply();};bar.append(label,cancel);}
function addFriendMessageActions(m,bubble){const actions=document.createElement("div");actions.className="gfs-message-actions";const reply=document.createElement("button");reply.textContent="↩ Reply";reply.onclick=()=>{pendingFriendReply={id:m.id,body:m.body};showFriendReply();$("friendChatInput").focus();};actions.append(reply);const picker=document.createElement("div");picker.className="gfs-reaction-picker hidden";["❤️","🥰","🤣","😮","🥺","👍","😡"].forEach(emoji=>{const b=document.createElement("button");b.textContent=emoji;b.onclick=async()=>{try{await api("/api/friends/"+encodeURIComponent(activeFriendChat.userId)+"/messages/"+m.id+"/reaction",{emoji});await loadFriendMessages();}catch(e){showMessage(e.message,true);}};picker.append(b);});let timer; bubble.addEventListener("pointerdown",()=>{timer=setTimeout(()=>picker.classList.remove("hidden"),450);});["pointerup","pointerleave","pointercancel"].forEach(ev=>bubble.addEventListener(ev,()=>clearTimeout(timer)));actions.append(picker);const reactions=document.createElement("div");reactions.className="gfs-message-reactions";(m.reactions||[]).forEach(r=>{const b=document.createElement("button");b.textContent=r.emoji+" "+r.count;b.onclick=async()=>{try{await api("/api/friends/"+encodeURIComponent(activeFriendChat.userId)+"/messages/"+m.id+"/reaction",{emoji:r.mine?null:r.emoji});await loadFriendMessages();}catch(e){showMessage(e.message,true);}};reactions.append(b);});actions.append(reactions);bubble.append(actions);}
async function loadFriendMessages() {
  if (!activeFriendChat) return;
  try {
    const d = await api("/api/friends/" +
      encodeURIComponent(activeFriendChat.userId) + "/messages");
    const box = $("friendChatMessages");
    box.replaceChildren();
    (d.messages || []).forEach(m => {
      const bubble = document.createElement("div");
      bubble.className = "bubble" + (m.mine ? " mine" : "");
      if(m.replyTo){const quote=document.createElement("div");quote.className="gfs-reply-quote";quote.textContent="↩ "+m.replyTo.body;bubble.append(quote);}const body=document.createElement("div");body.textContent=m.body;bubble.append(body);addFriendMessageActions(m,bubble);
      box.append(bubble);
    });
    box.scrollTop = box.scrollHeight;
  } catch (e) {
    showMessage(e.message, true);
  }
}

async function sendFriendMessage() {
  if (!activeFriendChat) return;
  const input = $("friendChatInput");
  const body = input.value.trim();
  if (!body) return;
  $("friendChatSend").disabled = true;
  try {
    await api("/api/friends/" +
      encodeURIComponent(activeFriendChat.userId) + "/messages", {body,replyToId:pendingFriendReply?pendingFriendReply.id:null});
    input.value = ""; pendingFriendReply=null; showFriendReply();
    await loadFriendMessages();
  } catch (e) {
    showMessage(e.message, true);
  } finally {
    $("friendChatSend").disabled = false;
  }
}

$("friendChatSend").onclick = sendFriendMessage;
$("friendChatInput").onkeydown = e => {
  if (e.key === "Enter") sendFriendMessage();
};
$("friendChatBack").onclick = () => {
  activeFriendChat = null;
  setView("friends");
  loadFriends();
};

// Replace the Friends renderer to include a private Message button.
async function loadFriends() {
  try {
    const d = await api("/api/friends");
    const box = $("friendList");
    box.replaceChildren();
    if (!d.friends || !d.friends.length) {
      box.textContent = "No friends yet.";
      return;
    }
    d.friends.forEach(friend => {
      const item = document.createElement("div");
      item.className = "friend-item";
      const title = document.createElement("b");
      title.textContent = friend.nickname || friend.name || friend.username;
      const details = document.createElement("small");
      details.textContent = friend.userId + " · " + friend.country + " · " + friend.gender;

      const message = document.createElement("button");
      message.textContent = "Open Friend Chat";
      message.onclick = () => openFriendChat(friend);

      const edit = document.createElement("button");
      edit.textContent = "Edit nickname";
      edit.onclick = async () => {
        const value = prompt("Enter a private nickname (max 30 characters):",
          friend.nickname || "");
        if (value === null) return;
        if (!value.trim() || value.trim().length > 30) {
          showMessage("Nickname must be 1 to 30 characters.", true);
          return;
        }
        try {
          await api("/api/friends/nickname", {
            userId:friend.userId, nickname:value.trim()
          });
          await loadFriends();
        } catch (e) { showMessage(e.message, true); }
      };

      const remove = document.createElement("button");
      remove.textContent = "Remove nickname";
      remove.onclick = async () => {
        if (!confirm("Remove your private nickname?")) return;
        try {
          await apiMethod("/api/friends/nickname/" +
            encodeURIComponent(friend.userId), "DELETE");
          await loadFriends();
        } catch (e) { showMessage(e.message, true); }
      };

      item.append(title,details,message,edit,remove);
      box.append(item);
    });
  } catch (e) {
    showMessage(e.message, true);
  }
}


// GFS_ADMIN_FULL_V2 - Admin dashboard frontend
let adminUserCache = [];

let adminMonitorTimer=null;
async function loadAdminMonitoring() {
 const panel=$("adminLiveMonitoring");if(!panel)return;
 try {
  const data=await api("/api/admin/monitoring");
  panel.replaceChildren();
  const title=document.createElement("b");title.textContent="Live User Monitoring";panel.append(title);
  const summary=document.createElement("p");summary.textContent="Online: "+data.onlineUsers+" | Offline: "+data.users.filter(u=>u.status==="offline").length;panel.append(summary);
  const countries=document.createElement("p");countries.textContent="Online by country: "+(data.countries.map(c=>c.country+" ("+c.count+")").join(", ")||"No users online");panel.append(countries);
  const list=document.createElement("div");list.style.maxHeight="420px";list.style.overflowY="auto";
  data.users.forEach(u=>{
   const item=document.createElement("div");item.style.padding="9px 0";item.style.borderTop="1px solid #30496d";
   const name=document.createElement("b");name.textContent=u.full_name+" ("+u.user_code+")";
   const detail=document.createElement("p");detail.style.margin="4px 0";detail.textContent=u.country+" • "+u.status.toUpperCase()+" • Last seen: "+(u.last_seen?new Date(u.last_seen).toLocaleString():"Not recorded");
   item.append(name,detail);list.append(item);
  });
  panel.append(list);
 } catch(e) {panel.textContent="Live Monitoring: "+e.message;}
}
async function loadAdminSecurity(panel) {
 try {
  const data=await api("/api/admin/security");
  panel.replaceChildren();
  const heading=document.createElement("h3");heading.textContent="Security Monitoring";panel.append(heading);
  const summary=document.createElement("p");summary.textContent="Recorded security events: "+data.summary.reduce((n,e)=>n+e.count,0);panel.append(summary);
  data.summary.forEach(e=>{const row=document.createElement("p");row.textContent=e.event_type.replaceAll("_"," ").toUpperCase()+": "+e.count;panel.append(row);});
  data.events.forEach(e=>{const row=document.createElement("div");row.style.padding="10px 0";row.style.borderTop="1px solid #30496d";row.textContent=e.event_type.replaceAll("_"," ").toUpperCase()+" • "+new Date(e.created_at+"Z").toLocaleString();panel.append(row);});
  if(!data.events.length){const empty=document.createElement("p");empty.textContent="No security events recorded yet.";panel.append(empty);}
 } catch(e){panel.textContent="Security Monitoring: "+e.message;}
}
async function loadAdminPanel() {
 try {
   const [stats,settings,users,reports,activity] = await Promise.all([
     api("/api/admin/stats"),
     api("/api/admin/settings"),
     api("/api/admin/users"),
     api("/api/admin/reports"),
     api("/api/admin/activity")
   ]);

   $("adminTotal").textContent = stats.totalUsers;
   $("adminOnline").textContent = stats.onlineUsers;
   $("adminReports").textContent = stats.openReports;

   $("adminAdsEnabled").checked = settings.adsEnabled;
   $("adminAdsStatus").textContent = settings.adsEnabled
     ? "Advertisements are ON."
     : "Advertisements are OFF.";

   adminUserCache = users.users || [];
    const countryFilter = $("adminCountryFilter");
    const previousCountry = countryFilter.value;
    const countries = [...new Set(adminUserCache.map(u => u.country).filter(Boolean))].sort();
    countryFilter.replaceChildren(new Option("All Countries", ""));
    countries.forEach(country => countryFilter.add(new Option(country, country)));
    countryFilter.value = countries.includes(previousCountry) ? previousCountry : "";
   renderAdminUsers();
   renderAdminReports(reports.reports || []);
   renderAdminActivity(activity.activity || []);
   await loadAdminMonitoring();
   if(!adminMonitorTimer)adminMonitorTimer=setInterval(loadAdminMonitoring,15000);
 } catch(e) {
   showMessage("Admin Panel: " + e.message,true);
 }
}

$("adminAdsEnabled").onchange = async () => {
 const control = $("adminAdsEnabled");
 const wanted = control.checked;
 control.disabled = true;
 try {
   const result = await api("/api/admin/settings/ads",{enabled:wanted});
   control.checked = result.adsEnabled;
   $("adminAdsStatus").textContent = result.adsEnabled
     ? "Advertisements are ON."
     : "Advertisements are OFF.";
   showMessage("Advertisement setting saved.");
 } catch(e) {
   control.checked = !wanted;
   showMessage(e.message,true);
 } finally {
   control.disabled = false;
 }
};

["adminUserSearch","adminCountryFilter","adminGenderFilter","adminStatusFilter"].forEach(id => $(id).addEventListener(id === "adminUserSearch" ? "input" : "change", renderAdminUsers));

function renderAdminUsers() {
 const box = $("adminUsers");
 box.replaceChildren();

 const term = ($("adminUserSearch").value || "").trim().toLowerCase();
  const country = $("adminCountryFilter").value;
  const gender = $("adminGenderFilter").value;
  const status = $("adminStatusFilter").value;
  const users = adminUserCache.filter(u =>
    (!term || [u.full_name,u.user_code,u.email,u.phone].some(v => String(v ?? "").toLowerCase().includes(term))) &&
    (!country || u.country === country) &&
    (!gender || String(u.gender || "").toLowerCase() === gender) &&
    (!status || String(u.status || "").toLowerCase() === status)
  );

 $("adminUserCount").textContent =
   "Showing " + users.length + " of " + adminUserCache.length + " loaded users.";

 if (!users.length) {
   box.textContent = "No matching users found.";
   return;
 }

 users.forEach(user => {
   const card = document.createElement("div");
   card.className = "admin-user-card";

   const heading = document.createElement("b");
   heading.textContent = user.full_name || "Unnamed user";

   const details = document.createElement("div");
   details.className = "admin-user-details";

   const fields = [
     ["GFS ID",user.user_code],
     ["Gender",user.gender],
     ["Phone",user.phone],
     ["Email",user.email],
     ["Country",user.country],
     ["Account",user.status],
     ["Joined",user.created_at]
   ];

   fields.forEach(([label,value]) => {
     const line = document.createElement("div");
     const strong = document.createElement("strong");
     strong.textContent = label + ": ";
     const span = document.createElement("span");
     span.textContent = value == null ? "—" : String(value);
     line.append(strong,span);
     details.append(line);
   });

   const controls = document.createElement("div");
   controls.className = "admin-user-controls";

   const select = document.createElement("select");
   select.setAttribute("aria-label","Change user account status");
   ["active","suspended","banned"].forEach(status =>
     select.add(new Option(status,status))
   );
   select.value = user.status;

   const save = document.createElement("button");
   save.className = "soft-btn";
   save.textContent = "Save Status";
   save.onclick = async () => {
     save.disabled = true;
     try {
       await apiMethod("/api/admin/users/" + user.id + "/status","POST",{
         status:select.value
       });
       showMessage("User status updated.");
       await loadAdminPanel();
     } catch(e) {
       showMessage(e.message,true);
       save.disabled = false;
     }
   };

   controls.append(select,save);
   card.append(heading,details,controls);
   box.append(card);
 });
}

function renderAdminReports(reports) {
 const box = $("adminReportList");
 box.replaceChildren();

 if (!reports.length) {
   box.textContent = "No reports found.";
   return;
 }

 reports.forEach(report => {
   const item = document.createElement("div");
   item.className = "admin-row";

   const title = document.createElement("b");
   title.textContent = "Report #" + report.id + " · " + report.reason;

   const info = document.createElement("p");
   info.textContent =
     "From: " + report.reporter +
     " · Reported user: " + report.reported +
     " · Status: " + report.status;

   const excerpt = document.createElement("p");
   excerpt.textContent = report.message_excerpt || "";

   item.append(title,info,excerpt);
   box.append(item);
 });
}

function renderAdminActivity(rows) {
 const box = $("adminActivity");
 box.replaceChildren();

 if (!rows.length) {
   box.textContent = "No admin activity yet.";
   return;
 }

 rows.forEach(row => {
   const item = document.createElement("div");
   item.className = "admin-row";
   item.textContent =
     "#" + row.id + " · " + row.action +
     (row.target_user_id ? " · User ID " + row.target_user_id : "") +
     " · " + (row.created_at || "");
   box.append(item);
 });
}



/* GFS SUPER ADMIN DASHBOARD V1 */
(() => {
  const admin = document.getElementById("adminView");
  if (!admin || admin.dataset.superDashboard === "ready") return;
  admin.dataset.superDashboard = "ready";

  const header = [...admin.children].filter(el =>
    el.matches(".eyebrow, h2, p.subtext")
  );
  const stats = admin.querySelector(".admin-stats");
  const cards = [...admin.querySelectorAll(":scope > .admin-card")];

  const findCard = id => cards.find(card => card.querySelector("#" + id));

  const ads = findCard("adminAdsEnabled");
  const users = findCard("adminUsers");
  const reports = findCard("adminReportList");
  const activity = findCard("adminActivity");

  const layout = document.createElement("div");
  layout.className = "admin-layout";

  const sidebar = document.createElement("aside");
  sidebar.className = "admin-sidebar";
  sidebar.innerHTML = `
    <div class="admin-side-brand">
      <span class="admin-side-logo">GF</span>
      <div><b>SUPER ADMIN</b><small>Control Center</small></div>
    </div>
    <div class="admin-side-label">WORKSPACE</div>
    <nav class="admin-side-nav" aria-label="Admin sections"></nav>
    <div class="admin-side-footer">Global Friend Stranger<br><small>Administration Panel</small></div>
  `;

  const content = document.createElement("div");
  content.className = "admin-content";

  const pages = [
    ["overview", "▦", "Overview"],
    ["users", "♙", "User Management"],
    ["reports", "⚑", "Reports"],
    ["activity", "◷", "Activity Log"],
    ["security", "⚿", "Security Monitoring"],
    ["ads", "◇", "Advertisement"]
  ];

  const pageNodes = {};
  pages.forEach(([id, icon, label], index) => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "admin-side-link" + (index === 0 ? " active" : "");
    button.innerHTML = `<span>${icon}</span><b>${label}</b>`;
    button.addEventListener("click", () => {
      Object.entries(pageNodes).forEach(([key, node]) => {
        node.classList.toggle("hidden", key !== id);
      });
      sidebar.querySelectorAll(".admin-side-link").forEach((item, i) => {
        item.classList.toggle("active", pages[i][0] === id);
      });
    });
    sidebar.querySelector(".admin-side-nav").append(button);

    const page = document.createElement("section");
    page.className = "admin-page" + (index === 0 ? "" : " hidden");
    pageNodes[id] = page;
    content.append(page);
  });

  const heading = document.createElement("div");
  heading.className = "admin-page-heading";
  heading.innerHTML = `
    <div><div class="eyebrow">ADMINISTRATION</div>
    <h3 id="adminSectionTitle">Overview</h3>
    <p class="subtext">Manage your Global Friend Stranger platform.</p></div>
    <span class="admin-secure-label">● Secure Admin</span>
  `;
  content.prepend(heading);

  if (stats) pageNodes.overview.append(stats);
  const overviewNote = document.createElement("div");
  overviewNote.className = "admin-overview-note";
  overviewNote.innerHTML = "<b>Platform Overview</b><p>Statistics shown here are supplied by the existing Admin API.</p>";
  pageNodes.overview.append(overviewNote);
  const monitoringPanel=document.createElement("div");monitoringPanel.id="adminLiveMonitoring";monitoringPanel.className="admin-overview-note";monitoringPanel.innerHTML="<b>Live User Monitoring</b><p>Loading online users...</p>";pageNodes.overview.append(monitoringPanel);

  if (users) pageNodes.users.append(users);
  if (reports) pageNodes.reports.append(reports);
  if (activity) pageNodes.activity.append(activity);
  if (ads) pageNodes.ads.append(ads);
  const securityPanel=document.createElement("div");securityPanel.className="admin-overview-note";securityPanel.textContent="Loading security events...";pageNodes.security.append(securityPanel);

  const known = [users, reports, activity, ads].filter(Boolean);
  cards.filter(card => !known.includes(card)).forEach(card => {
    pageNodes.overview.append(card);
  });

  admin.replaceChildren(...header, layout);
  layout.append(sidebar, content);

  const title = content.querySelector("#adminSectionTitle");
  sidebar.querySelectorAll(".admin-side-link").forEach((button, index) => {
    button.addEventListener("click", () => {
      title.textContent = pages[index][2];
    });
  });
  sidebar.querySelectorAll(".admin-side-link")[4].addEventListener("click",()=>loadAdminSecurity(securityPanel));
})();
