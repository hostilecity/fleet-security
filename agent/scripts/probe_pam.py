import subprocess,os,sys
import ctypes, sys
from ctypes import *
lib=CDLL("libpam.so.0"); libc=CDLL("libc.so.6")
class Msg(Structure): _fields_=[("style",c_int),("msg",c_char_p)]
class Resp(Structure): _fields_=[("resp",c_void_p),("rc",c_int)]
CONV=CFUNCTYPE(c_int,c_int,POINTER(POINTER(Msg)),POINTER(POINTER(Resp)),c_void_p)
class Conv(Structure): _fields_=[("conv",CONV),("p",c_void_p)]
libc.calloc.restype=c_void_p; libc.strdup.restype=c_void_p; libc.strdup.argtypes=[c_char_p]
lib.pam_strerror.restype=c_char_p
DLY=CFUNCTYPE(None,c_int,c_uint,c_void_p)(lambda *a: None)
def run(service,user,what,answers,verbose=False):
    answers=list(answers)
    def f(n,m,r,_):
        a=cast(libc.calloc(n,sizeof(Resp)),POINTER(Resp))
        for i in range(n):
            s=m[i].contents
            if verbose: print("   ",s.style,s.msg)
            if s.style in(1,2): a[i].resp=libc.strdup(answers.pop(0) if answers else b"")
        r[0]=a; return 0
    cb=CONV(f); h=c_void_p(); c=Conv(cb,None)
    if lib.pam_start(service.encode(),user.encode(),byref(c),byref(h)): return "start failed"
    lib.pam_set_item(h,10,DLY)
    rc={"auth":lib.pam_authenticate,"acct":lib.pam_acct_mgmt,"pw":lib.pam_chauthtok}[what](h,0)
    lib.pam_end(h,rc); return rc

print('##### t1',flush=True)
def t1():
    def w(p,s): open(p,'w').write(s)
    sh=lambda c: subprocess.run(c,shell=True,capture_output=True,text=True).stdout
    sh("useradd -M vmt; echo 'vmt:Right-pass-1' | chpasswd")
    def lock(auth,acct="account required pam_permit.so\n",conf="",n=6,user="vmt",good=b"Right-pass-1"):
        sh("rm -f /run/faillock/*"); w("/etc/pam.d/tsvc",auth+acct); w("/etc/security/faillock.conf",conf)
        bad=[run("tsvc",user,"auth",[b"x"]) for _ in range(n)]
        ok=run("tsvc",user,"auth",[good]); 
        return bad,ok,sh(f"faillock --user {user}").count(" V")
    U="auth [success=1 default=ignore] pam_unix.so nodelay\n"; D="auth requisite pam_deny.so\nauth required pam_permit.so\n"
    P="auth requisite pam_faillock.so preauth\n"; F="auth [default=die] pam_faillock.so authfail\n"
    F2="auth [success=2 default=ignore] pam_unix.so nodelay\n"
    S="auth sufficient pam_faillock.so authsucc\n"
    print("full     ",lock(P+F2+F+D))
    print("jump1bad ",lock(P+U+F+D), "unix success=1 lands on requisite deny")
    print("no preauth",lock(F2+F+D))
    print("authsucc only",lock("auth [success=1 default=bad] pam_unix.so nodelay\n"+F+S+D))
    print("preauth only",lock(P+U+D))
    print("preauth optional",lock("auth optional pam_faillock.so preauth\n"+F2+F+D))
    print("deny0",lock(P+F2+F+D,conf="deny = 0\n"))
    print("conf deny 10, arg 3 on preauth only",lock("auth requisite pam_faillock.so preauth deny=3\n"+F2+F+D,conf="deny=10\n"))
    print("conf deny 10, arg 3 on authfail only",lock(P+F2+"auth [default=die] pam_faillock.so authfail deny=3\n"+D,conf="deny=10\n"))
    print("unix sufficient",lock(P+"auth sufficient pam_unix.so nodelay\n"+F+D))
    print("die + required",lock("auth required pam_faillock.so preauth\n"+F2+F+D))
    for c in ["deny 4\n","deny= 4\n"," deny = 4 # x\n","deny = 4x\n","DENY = 4\n","deny = \n","deny\n","deny = 2\ndeny = 5\n","bogus = 1\ndeny = 4\n","deny = -1\n","deny = 4 5\n","[x]\ndeny=4\n", "deny == 4\n","deny = 04\n","deny = 0x4\n"]:
        print(repr(c),lock(P+F2+F+D,conf=c))
    sh("echo 'root:Right-pass-1' | chpasswd")
    for c in ["","even_deny_root\n","root_unlock_time = 60\n","even_deny_root = no\n","even_deny_root = 0\n"]:
        print("root",repr(c),lock(P+F2+F+D,conf=c,user="root"))
    print("arg root_unlock", lock("auth requisite pam_faillock.so preauth root_unlock_time=60\n"+F2+"auth [default=die] pam_faillock.so authfail root_unlock_time=60\n"+D,user="root"))
    print("arg root_unlock authfail only", lock(P+F2+"auth [default=die] pam_faillock.so authfail root_unlock_time=60\n"+D,user="root"))
globals()['t1']()

print('##### t3',flush=True)
def t3():
    def w(p,s): open(p,'w').write(s)
    sh=lambda c: subprocess.run(c,shell=True,capture_output=True,text=True).stdout
    sh("useradd -M vmt")
    A,B,C=b"Aaaa-pass-111",b"Bbbb-pass-222",b"Cccc-pass-333"
    def ch(ruid,answers,user="vmt"):
        pid=os.fork()
        if pid==0:
            os.setresuid(ruid,0,0); os._exit(run("tpw",user,"pw",answers))
        return os.waitstatus_to_exitcode(os.waitpid(pid,0)[1])
    uid=int(sh("id -u vmt"))
    def hist(stack,conf="",ruid=uid,user="vmt"):
        sh("rm -f /etc/security/opasswd; touch /etc/security/opasswd; chmod 600 /etc/security/opasswd")
        sh(f"echo '{user}:Aaaa-pass-111' | chpasswd"); w("/etc/pam.d/tpw",stack); w("/etc/security/pwhistory.conf",conf)
        cur=[] if ruid==0 else [A]
        r1=ch(ruid,cur+[B,B,B,B],user); b=sh(f"getent shadow {user}")
        cur=[] if ruid==0 else [B]
        before=sh(f"getent shadow {user}").split(":")[1]
        r2=ch(ruid,cur+[A,A,A,A,A,A],user); after=sh(f"getent shadow {user}").split(":")[1]
        return r1,r2,"REUSED" if before!=after else "refused", "opasswd lines",sh("wc -l < /etc/security/opasswd").strip()
    D="password requisite pam_deny.so\npassword required pam_permit.so\n"
    UA="password [success=1 default=ignore] pam_unix.so obscure use_authtok try_first_pass yescrypt\n"
    UN="password [success=1 default=ignore] pam_unix.so obscure yescrypt\n"
    H="password requisite pam_pwhistory.so\n"
    
    def p(n,st,**k): print(n.ljust(34),hist(st,**k))
    p("required no ua","password required pam_pwhistory.so\n"+UN+D)
    p("[default=die success=ok] no ua","password [success=ok default=die] pam_pwhistory.so\n"+UN+D)
    p("[default=bad success=ok] no ua","password [success=ok default=bad] pam_pwhistory.so\n"+UN+D)
    p("[success=ignore default=die] no ua","password [success=ignore default=die] pam_pwhistory.so\n"+UN+D)
    p("[success=1 default=ignore] skip","password [success=1 default=ignore] pam_pwhistory.so\n"+D+UN+D)
    p("[default=ignore] maxtries=die","password [maxtries=die default=ignore] pam_pwhistory.so\n"+UN+D)
    p("[default=die] authtok_err=ignore","password [success=ok maxtries=ignore default=die] pam_pwhistory.so\n"+UN+D)
    p("unix ua twice","password [success=ok default=bad] pam_pwhistory.so\npassword required pam_unix.so yescrypt\n")
    p("unix required, then pwh, unix","password required pam_pwhistory.so\npassword sufficient pam_unix.so yescrypt\npassword required pam_deny.so\n")
globals()['t3']()

print('##### t4',flush=True)
def t4():
    def w(p,s): open(p,'w').write(s)
    sh=lambda c: subprocess.run(c,shell=True,capture_output=True,text=True).stdout
    sh("useradd -M vmt")
    login=open("/etc/login.defs").read()
    def h(opts,method="keep"):
        t=login
        if method!="keep":
            t="\n".join(l for l in login.splitlines() if not l.startswith("ENCRYPT_METHOD"))+"\n"+method
        w("/etc/login.defs",t)
        w("/etc/pam.d/tpw","password required pam_unix.so "+opts+"\n")
        sh("usermod -p x vmt")
        rc=run("tpw","vmt","pw",[b"Cccc-pass-333"]*4)
        return rc,sh("getent shadow vmt").split(":")[1][:4]
    print("login.defs:",[l for l in login.splitlines() if l.startswith("ENCRYPT")])
    for o,m in [("yescrypt","keep"),("sha512","keep"),("","keep"),("","ENCRYPT_METHOD SHA512\n"),("",""),("sha512 yescrypt","keep"),("yescrypt sha512","keep"),("yescrypt md5","keep"),("bigcrypt","keep"),("","ENCRYPT_METHOD MD5\nENCRYPT_METHOD YESCRYPT\n"),("","ENCRYPT_METHOD YESCRYPT\nENCRYPT_METHOD MD5\n"),("","ENCRYPT_METHOD DES\n"),("","ENCRYPT_METHOD sha256\n"),("","ENCRYPT_METHOD bogus\n"),("YESCRYPT","ENCRYPT_METHOD MD5\n"),("sha512=x","ENCRYPT_METHOD MD5\n"),("gost_yescrypt","keep"),("blowfish","keep"),("sha512crypt","ENCRYPT_METHOD MD5\n"),("",'ENCRYPT_METHOD "SHA512"\n'),("","ENCRYPT_METHOD=SHA512\n"),("","ENCRYPT_METHOD SHA512 # x\n")]:
        print(repr(o),repr(m),h(o,m))
    # nullok
    w("/etc/login.defs",login); sh("passwd -d vmt")
    for o in ["","nullok","nullok_secure","nullresetok","NULLOK","nullok=1"]:
        w("/etc/pam.d/ta",f"auth required pam_unix.so nodelay {o}\n"); print("nullok",repr(o),run("ta","vmt","auth",[b""]))
globals()['t4']()

print('##### t5',flush=True)
w=lambda p,s: open(p,'w').write(s)
for name,txt in {"upper":"AUTH REQUIRED pam_permit.so\n","dash":"-auth required pam_nothere.so\nauth required pam_permit.so\n","missingmod":"auth required pam_nothere.so\n","cont":"auth \\\n required pam_permit.so\n","comment":"auth required pam_permit.so#x\n","at":"@include tb\n","AT":"@INCLUDE tb\n","atmissing":"auth required pam_permit.so\n@include nothere\n","badword":"auth requird pam_permit.so\nauth required pam_permit.so\n","badtype":"auht required pam_deny.so\nauth required pam_permit.so\n","nomod":"auth required\nauth required pam_permit.so\n","badaction":"auth [success=okk default=bad] pam_permit.so\n","inc":"auth include tb\n","sub":"auth substack tb\n","cr":"auth required pam_permit.so\r\n","spaces":"auth [success = 1   default=ignore] pam_permit.so\nauth requisite pam_deny.so\nauth required pam_permit.so\n","brk":"auth [ success=ok default=bad ] pam_permit.so\n","contcomment":"auth required pam_deny.so # x \\\nauth required pam_permit.so\n","longline":"auth required pam_permit.so "+"x"*3000+"\n","atrel2":"@include /etc/pam.d/tb\n","leadcont":"# c \\\nauth required pam_permit.so\n","jump":"auth [success=5 default=ignore] pam_permit.so\nauth required pam_permit.so\n","jumpexact":"auth required pam_permit.so\nauth [success=1 default=ignore] pam_permit.so\nauth required pam_deny.so\n","sesscase":"Auth Required pam_permit.so\n","tab":"auth\trequired\tpam_permit.so\n","ff":"auth\frequired pam_permit.so\n","nl_eof":"auth required pam_permit.so","cont_eof":"auth required pam_permit.so \\"}.items():
    w("/etc/pam.d/tb","auth required pam_permit.so\n"); w("/etc/pam.d/cc",txt); print(name,run("cc","vmt","auth",[b""]))