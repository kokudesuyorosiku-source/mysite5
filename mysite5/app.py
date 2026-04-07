import os
import json
import uuid
from datetime import datetime, timedelta
from flask import Flask, render_template, request, jsonify, session, redirect
from werkzeug.security import generate_password_hash, check_password_hash

# ─────────────────────────────────────────────────────────
#  アプリ設定
# ─────────────────────────────────────────────────────────
app = Flask(__name__)

# SECRET_KEY: Render の環境変数から取得、なければデフォルト値
app.secret_key = os.environ.get("SECRET_KEY", "mysite-default-secret-key-xyz987abc")

# セッションを30日間維持（ブラウザを閉じてもログイン状態が続く）
app.config["SESSION_PERMANENT"]          = True
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(days=30)
app.config["MAX_CONTENT_LENGTH"]         = 50 * 1024 * 1024  # 50MB

# ─────────────────────────────────────────────────────────
#  パス設定（Render でも動くように絶対パスで管理）
# ─────────────────────────────────────────────────────────
BASE_DIR      = os.path.dirname(os.path.abspath(__file__))
DATA_FILE     = os.path.join(BASE_DIR, "data.json")
UPLOAD_FOLDER = os.path.join(BASE_DIR, "static", "uploads")

# フォルダが無ければ作成（Render 起動時に必ず実行される）
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

ALLOW_ALL = {"png", "jpg", "jpeg", "gif", "webp", "mp4", "webm", "mov"}
ALLOW_VID = {"mp4", "webm", "mov"}


# ─────────────────────────────────────────────────────────
#  ヘルパー関数
# ─────────────────────────────────────────────────────────
def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M")

def get_ext(filename):
    return filename.rsplit(".", 1)[-1].lower() if "." in filename else ""

def is_video(filename):
    return get_ext(filename) in ALLOW_VID

def load_data():
    if not os.path.exists(DATA_FILE):
        default = {
            "users": [],
            "pages": {
                "home":    {"title": "ホーム",             "content": "ようこそ！このサイトへ。\n左のメニューからページを切り替えられます。"},
                "about":   {"title": "このサイトについて",  "content": "このサイトについての説明をここに書いてください。"},
                "contact": {"title": "お問い合わせ",        "content": "Discordかコメント欄からお気軽にどうぞ！"}
            },
            "threads":  [],
            "comments": [],
            "discord":  "https://discord.gg/your-invite-code"
        }
        save_data(default)
        return default
    with open(DATA_FILE, "r", encoding="utf-8") as f:
        return json.load(f)

def save_data(data):
    with open(DATA_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)

def get_user():
    uid = session.get("uid")
    if not uid:
        return None
    data = load_data()
    for u in data["users"]:
        if u["id"] == uid:
            return u
    return None

def is_admin(user):
    return bool(user) and user.get("role") == "admin"


# ─────────────────────────────────────────────────────────
#  ページルート
# ─────────────────────────────────────────────────────────
@app.route("/")
def index():
    user = get_user()
    if not user:
        return redirect("/login")
    session.permanent = True
    data = load_data()
    return render_template(
        "index.html",
        pages_json  = json.dumps(data["pages"], ensure_ascii=False),
        discord_url = data["discord"],
        username    = user["name"],
        is_admin    = is_admin(user)
    )

@app.route("/login")
def login_page():
    if get_user():
        return redirect("/")
    return render_template("auth.html")

@app.route("/ping")
def ping():
    return "OK", 200


# ─────────────────────────────────────────────────────────
#  認証 API
# ─────────────────────────────────────────────────────────
@app.route("/api/register", methods=["POST"])
def register():
    b = request.get_json(silent=True) or {}
    name  = str(b.get("name",  "")).strip()
    email = str(b.get("email", "")).strip().lower()
    pw    = str(b.get("password", ""))

    if not name or not email or not pw:
        return jsonify({"ok": False, "msg": "すべての項目を入力してください"}), 400
    if len(name) < 2:
        return jsonify({"ok": False, "msg": "名前は2文字以上必要です"}), 400
    if "@" not in email:
        return jsonify({"ok": False, "msg": "正しいメールアドレスを入力してください"}), 400
    if len(pw) < 6:
        return jsonify({"ok": False, "msg": "パスワードは6文字以上必要です"}), 400

    data = load_data()
    for u in data["users"]:
        if u["name"].lower() == name.lower():
            return jsonify({"ok": False, "msg": "この名前はすでに使われています"}), 400
        if u["email"] == email:
            return jsonify({"ok": False, "msg": "このメールはすでに登録されています"}), 400

    # 最初の登録者が管理者
    role = "admin" if len(data["users"]) == 0 else "member"

    new_user = {
        "id":       str(uuid.uuid4()),
        "name":     name,
        "email":    email,
        "password": generate_password_hash(pw),
        "role":     role,
        "joined":   now()
    }
    data["users"].append(new_user)
    save_data(data)
    session.permanent = True
    session["uid"] = new_user["id"]
    return jsonify({"ok": True, "name": name, "role": role})


@app.route("/api/login", methods=["POST"])
def login():
    b = request.get_json(silent=True) or {}
    email = str(b.get("email", "")).strip().lower()
    pw    = str(b.get("password", ""))

    if not email or not pw:
        return jsonify({"ok": False, "msg": "メールとパスワードを入力してください"}), 400

    data = load_data()
    for u in data["users"]:
        if u["email"] == email:
            if check_password_hash(u["password"], pw):
                session.permanent = True
                session["uid"] = u["id"]
                return jsonify({"ok": True, "name": u["name"], "role": u.get("role", "member")})
            return jsonify({"ok": False, "msg": "パスワードが違います"}), 401

    return jsonify({"ok": False, "msg": "このメールアドレスは登録されていません"}), 401


@app.route("/api/logout", methods=["POST"])
def logout():
    session.clear()
    return jsonify({"ok": True})


@app.route("/api/me")
def me():
    user = get_user()
    if not user:
        return jsonify({"ok": False}), 401
    return jsonify({
        "ok":       True,
        "name":     user["name"],
        "email":    user["email"],
        "role":     user.get("role", "member"),
        "is_admin": is_admin(user)
    })


# ─────────────────────────────────────────────────────────
#  ユーザー管理 API（管理者のみ）
# ─────────────────────────────────────────────────────────
@app.route("/api/users")
def list_users():
    user = get_user()
    if not is_admin(user):
        return jsonify({"ok": False, "msg": "管理者のみ"}), 403
    data = load_data()
    users = [
        {"id": u["id"], "name": u["name"], "email": u["email"],
         "role": u.get("role", "member"), "joined": u.get("joined", "")}
        for u in data["users"]
    ]
    return jsonify({"ok": True, "users": users})


@app.route("/api/users/<uid>/promote", methods=["POST"])
def promote_user(uid):
    user = get_user()
    if not is_admin(user):
        return jsonify({"ok": False, "msg": "管理者のみ"}), 403
    data = load_data()
    for u in data["users"]:
        if u["id"] == uid:
            u["role"] = "admin"
            save_data(data)
            return jsonify({"ok": True})
    return jsonify({"ok": False, "msg": "ユーザーが見つかりません"}), 404


@app.route("/api/users/<uid>/demote", methods=["POST"])
def demote_user(uid):
    user = get_user()
    if not is_admin(user):
        return jsonify({"ok": False, "msg": "管理者のみ"}), 403
    if uid == user["id"]:
        return jsonify({"ok": False, "msg": "自分自身の権限は変更できません"}), 400
    data = load_data()
    for u in data["users"]:
        if u["id"] == uid:
            u["role"] = "member"
            save_data(data)
            return jsonify({"ok": True})
    return jsonify({"ok": False, "msg": "ユーザーが見つかりません"}), 404


# ─────────────────────────────────────────────────────────
#  ページ編集 API（管理者のみ）
# ─────────────────────────────────────────────────────────
@app.route("/api/page/<key>", methods=["POST"])
def save_page(key):
    user = get_user()
    if not is_admin(user):
        return jsonify({"ok": False, "msg": "管理者のみ編集できます"}), 403
    b = request.get_json(silent=True) or {}
    data = load_data()
    data["pages"].setdefault(key, {})
    data["pages"][key]["title"]   = str(b.get("title",   ""))
    data["pages"][key]["content"] = str(b.get("content", ""))
    save_data(data)
    return jsonify({"ok": True})


# ─────────────────────────────────────────────────────────
#  Discord API（管理者のみ）
# ─────────────────────────────────────────────────────────
@app.route("/api/discord", methods=["POST"])
def save_discord():
    user = get_user()
    if not is_admin(user):
        return jsonify({"ok": False, "msg": "管理者のみ変更できます"}), 403
    b = request.get_json(silent=True) or {}
    if not b.get("url"):
        return jsonify({"ok": False, "msg": "URLを入力してください"}), 400
    data = load_data()
    data["discord"] = str(b["url"])
    save_data(data)
    return jsonify({"ok": True})


# ─────────────────────────────────────────────────────────
#  スレッド API
# ─────────────────────────────────────────────────────────
@app.route("/api/threads")
def get_threads():
    if not get_user():
        return jsonify({"ok": False}), 401
    data = load_data()
    return jsonify({"ok": True, "threads": data.get("threads", [])})


@app.route("/api/threads", methods=["POST"])
def create_thread():
    user = get_user()
    if not user:
        return jsonify({"ok": False}), 401
    b = request.get_json(silent=True) or {}
    title = str(b.get("title", "")).strip()
    if not title:
        return jsonify({"ok": False, "msg": "タイトルを入力してください"}), 400
    thread = {
        "id":        str(uuid.uuid4())[:8],
        "title":     title[:80],
        "author":    user["name"],
        "content":   str(b.get("content", "")),
        "timestamp": now(),
        "replies":   [],
        "media":     []
    }
    data = load_data()
    data.setdefault("threads", []).append(thread)
    save_data(data)
    return jsonify({"ok": True, "thread": thread})


@app.route("/api/threads/<tid>")
def get_thread(tid):
    if not get_user():
        return jsonify({"ok": False}), 401
    data = load_data()
    for t in data.get("threads", []):
        if t["id"] == tid:
            return jsonify({"ok": True, "thread": t})
    return jsonify({"ok": False}), 404


@app.route("/api/threads/<tid>", methods=["DELETE"])
def delete_thread(tid):
    user = get_user()
    if not user:
        return jsonify({"ok": False}), 401
    data = load_data()
    for t in data.get("threads", []):
        if t["id"] == tid:
            if not is_admin(user) and t.get("author") != user["name"]:
                return jsonify({"ok": False, "msg": "削除できません"}), 403
            break
    data["threads"] = [t for t in data.get("threads", []) if t["id"] != tid]
    save_data(data)
    return jsonify({"ok": True})


@app.route("/api/threads/<tid>/reply", methods=["POST"])
def add_reply(tid):
    user = get_user()
    if not user:
        return jsonify({"ok": False}), 401
    b = request.get_json(silent=True) or {}
    content = str(b.get("content", "")).strip()
    if not content:
        return jsonify({"ok": False, "msg": "返信内容を入力してください"}), 400
    reply = {
        "id":        str(uuid.uuid4())[:8],
        "author":    user["name"],
        "content":   content[:1000],
        "timestamp": now(),
        "media":     []
    }
    data = load_data()
    for t in data.get("threads", []):
        if t["id"] == tid:
            t.setdefault("replies", []).append(reply)
            save_data(data)
            return jsonify({"ok": True, "reply": reply})
    return jsonify({"ok": False}), 404


@app.route("/api/threads/<tid>/reply/<rid>", methods=["DELETE"])
def delete_reply(tid, rid):
    user = get_user()
    if not user:
        return jsonify({"ok": False}), 401
    data = load_data()
    for t in data.get("threads", []):
        if t["id"] == tid:
            for r in t.get("replies", []):
                if r["id"] == rid:
                    if not is_admin(user) and r.get("author") != user["name"]:
                        return jsonify({"ok": False, "msg": "削除できません"}), 403
                    break
            t["replies"] = [r for r in t.get("replies", []) if r["id"] != rid]
            save_data(data)
            return jsonify({"ok": True})
    return jsonify({"ok": False}), 404


# ─────────────────────────────────────────────────────────
#  ファイルアップロード API
# ─────────────────────────────────────────────────────────
@app.route("/api/threads/<tid>/media", methods=["POST"])
def thread_media(tid):
    user = get_user()
    if not user:
        return jsonify({"ok": False}), 401
    if "file" not in request.files:
        return jsonify({"ok": False, "msg": "ファイルがありません"}), 400
    f = request.files["file"]
    if not f.filename or get_ext(f.filename) not in ALLOW_ALL:
        return jsonify({"ok": False, "msg": "jpg/png/gif/webp/mp4/mov のみ対応"}), 400
    fname = str(uuid.uuid4())[:12] + "." + get_ext(f.filename)
    f.save(os.path.join(UPLOAD_FOLDER, fname))
    url = "/static/uploads/" + fname
    rid = request.form.get("reply_id", "")
    data = load_data()
    for t in data.get("threads", []):
        if t["id"] == tid:
            target = t
            if rid:
                for r in t.get("replies", []):
                    if r["id"] == rid:
                        target = r
                        break
            target.setdefault("media", []).append({"url": url, "is_video": is_video(fname)})
            save_data(data)
            return jsonify({"ok": True, "url": url, "is_video": is_video(fname)})
    return jsonify({"ok": False}), 404


# ─────────────────────────────────────────────────────────
#  コメント API
# ─────────────────────────────────────────────────────────
@app.route("/api/comments")
def get_comments():
    if not get_user():
        return jsonify({"ok": False}), 401
    data = load_data()
    return jsonify({"ok": True, "comments": data.get("comments", [])})


@app.route("/api/comments", methods=["POST"])
def post_comment():
    user = get_user()
    if not user:
        return jsonify({"ok": False}), 401
    b = request.get_json(silent=True) or {}
    text = str(b.get("text", "")).strip()
    if not text:
        return jsonify({"ok": False, "msg": "コメントを入力してください"}), 400
    comment = {
        "id":        str(uuid.uuid4())[:8],
        "name":      user["name"],
        "text":      text[:500],
        "timestamp": now()
    }
    data = load_data()
    data.setdefault("comments", []).append(comment)
    save_data(data)
    return jsonify({"ok": True, "comment": comment})


@app.route("/api/comments/<cid>", methods=["DELETE"])
def delete_comment(cid):
    user = get_user()
    if not user:
        return jsonify({"ok": False}), 401
    data = load_data()
    data["comments"] = [
        c for c in data.get("comments", [])
        if not (c["id"] == cid and (is_admin(user) or c.get("name") == user["name"]))
    ]
    save_data(data)
    return jsonify({"ok": True})


# ─────────────────────────────────────────────────────────
#  起動
# ─────────────────────────────────────────────────────────
if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    print("=" * 50)
    print("  起動中... http://localhost:" + str(port))
    print("  動作確認: http://localhost:" + str(port) + "/ping")
    print("=" * 50)
    app.run(host="0.0.0.0", port=port, debug=False)