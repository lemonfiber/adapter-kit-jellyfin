"""lemonfiber's own account on a real media server without a password, given the held one through the adapter."""
import json, os, pathlib, subprocess, sys, time, urllib.error, urllib.request
PART, IMAGE = os.environ["PART"], os.environ["IMAGE"]
SERVER, ADAPTER = "http://127.0.0.1:18096", "http://127.0.0.1:18080"
OWN, HELD = "lemonfiber", "the-held-test-password-1"
CONFIG = pathlib.Path("/tmp/adapter")
CONFIG.mkdir(exist_ok=True)
(CONFIG / "lemonfiber.key").write_text("a-key-of-this-probe-0123456789abcdef")
wrong = []


def held(what, is_so, said=""):
    print(("OK   " if is_so else "RED  ") + what, said, flush=True)
    if not is_so:
        wrong.append(what)


def http(at, body=None, headers=None, method=None):
    data = json.dumps(body).encode() if body is not None else None
    asked = urllib.request.Request(at, data=data, method=method or ("POST" if body is not None else "GET"),
                                   headers={"Content-Type": "application/json", "Accept": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(asked, timeout=60) as got:
            status, text = got.status, got.read()
    except urllib.error.HTTPError as why:
        status, text = why.code, why.read()
    except OSError as why:
        return 0, str(why)
    try:
        return status, json.loads(text)
    except ValueError:
        return status, text[:300].decode(errors="replace")


def server(path, body=None, token=None, device="probe"):
    said = f'Client="probe", Device="{device}", DeviceId="{device}", Version="1"'
    if PART == "jellyfin":
        headers = {"Authorization": f"MediaBrowser {said}" + (f', Token="{token}"' if token else "")}
    else:
        headers = {"X-Emby-Authorization": f"Emby {said}", **({"X-Emby-Token": token} if token else {})}
    return http(SERVER + path, body, headers)


def opens(password, device="probe"):
    return server("/Users/AuthenticateByName", {"Username": OWN, "Pw": password}, device=device)


def asked(operation, **arguments):
    return http(f"{ADAPTER}/lemonfiber/identity.source/v1/{operation}", arguments,
                {"Authorization": "Bearer " + (CONFIG / "lemonfiber.key").read_text()})


def handed(**credential):
    (CONFIG / "upstream.json").write_text(json.dumps(credential))


def adapter(which):
    running = subprocess.Popen([f"/tmp/adapter-{which}", "--listen", "127.0.0.1:18080", "--upstream", SERVER, "--configuration", str(CONFIG)])
    for _ in range(60):
        if http(ADAPTER + "/lemonfiber/adapter/v1/about", headers={"Authorization": "Bearer " + (CONFIG / "lemonfiber.key").read_text()})[0] == 200:
            return running
        time.sleep(0.5)
    sys.exit("the adapter did not answer")


subprocess.run(["docker", "run", "-d", "--name", "media", "-p", "127.0.0.1:18096:8096", IMAGE], check=True)
handed(username=OWN, password=HELD)
before = adapter("before")
for _ in range(240):
    if asked("startup_completed") == (200, False):
        break
    time.sleep(1)
print("first setup:", asked("create_admin", name=OWN, password=HELD))
print("setup done:", asked("startup_completed"))
status, session = opens(HELD)
held("the held password opens after the first setup", status == 200, status)
who, token = session["User"]["Id"], session["AccessToken"]
status, _ = opens("")
held("an empty password is refused after the first setup", status in (401, 403), status)

status, said = server(f"/Users/{who}/Password", {"ResetPassword": True}, token)
held("the server refuses to take an administrator's password off", status == 400, (status, said))
status, said = server("/Users/New", {"Name": "second", "Password": "a-second-test-password"}, token)
second = said["Id"]
print("second made:", status)
print("its password:", server(f"/Users/{second}/Password", {"NewPw": "a-second-test-password"}, token)[0])


def ruled(whose, by, **fields):
    policy = server(f"/Users/{whose}", token=by)[1]["Policy"]
    return server(f"/Users/{whose}/Policy", {**policy, **fields}, by)


print("second administers:", ruled(second, token, IsAdministrator=True))
other = server("/Users/AuthenticateByName", {"Username": "second", "Pw": "a-second-test-password"}, device="second")[1]["AccessToken"]
print("own loses the role:", ruled(who, other, IsAdministrator=False))
print("own loses its password:", server(f"/Users/{who}/Password", {"ResetPassword": True}, other))
print("own has the role again:", ruled(who, other, IsAdministrator=True))
held("the account opens without a password now", opens("")[0] == 200)
held("the held password is refused now", opens(HELD)[0] in (401, 403))

held("household with the held password does not answer", asked("household")[0] != 200, asked("household"))
said = asked("whoever", name=OWN, password="", device="a-probe-device")
held("whoever tells that it opens without one", said[0] == 200 and bool((said[1] or {}).get("id")), said[0])
handed(username=OWN, password="")
status, said = asked("replace_admin_password", replacement=HELD)
held("an adapter from before the change refuses an empty one", status != 200, (status, said))
held("and leaves the account as it was", opens("")[0] == 200)
before.terminate()
before.wait()

after = adapter("after")
handed(username=OWN)
status, said = asked("replace_admin_password", replacement=HELD)
held("a missing password stays refused", status != 200, (status, said))
held("and leaves the account as it was", opens("")[0] == 200)
left = opens("", device="left-open")[1]
stands = left["AccessToken"] if isinstance(left, dict) else None
handed(username=OWN, password="")
status, said = asked("replace_admin_password", replacement=HELD)
held("with an empty one written down, the held one is put in force", status == 200, (status, said))
held("the held password opens", opens(HELD)[0] == 200)
held("an empty password is refused", opens("")[0] in (401, 403))
print("a session opened without a password from before still stands:", server("/Users/Me" if PART == "jellyfin" else f"/Users/{who}", token=stands)[0])
again = asked("replace_admin_password", replacement=HELD)
held("asked again with the empty one it is refused", again[0] != 200, again)
held("and the held password still opens", opens(HELD)[0] == 200)
handed(username=OWN, password=HELD)
status, said = asked("household")
own = [one for one in said if one["name"] == OWN] if status == 200 else []
held("the same adapter works with the held one, without a restart", bool(own), status)
held("the account still administers the server", bool(own) and own[0]["access"]["administrator"], own)
after.terminate()
print("WRONG:", wrong)
sys.exit(bool(wrong))
