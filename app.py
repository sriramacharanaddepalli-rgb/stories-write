import http.server
import socketserver
import os
import json
import hashlib
import secrets
import urllib.parse
import html
from datetime import datetime


# ============================================================
# CONFIGURATION
# ============================================================

HOST = "127.0.0.1"
PORT = 8000

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DATA_DIR = os.path.join(BASE_DIR, "data")
TEMPLATE_DIR = os.path.join(BASE_DIR, "templates")
STATIC_DIR = os.path.join(BASE_DIR, "static")


USERS_FILE = os.path.join(DATA_DIR, "users.json")
STORIES_FILE = os.path.join(DATA_DIR, "stories.json")
LIKES_FILE = os.path.join(DATA_DIR, "likes.json")
SAVES_FILE = os.path.join(DATA_DIR, "saves.json")
SESSIONS_FILE = os.path.join(DATA_DIR, "sessions.json")


# ============================================================
# CREATE REQUIRED DIRECTORIES / FILES
# ============================================================

def create_data_files():

    os.makedirs(DATA_DIR, exist_ok=True)

    files = {
        USERS_FILE: [],
        STORIES_FILE: [],
        LIKES_FILE: [],
        SAVES_FILE: [],
        SESSIONS_FILE: {}
    }

    for filename, default_data in files.items():

        if not os.path.exists(filename):

            with open(
                filename,
                "w",
                encoding="utf-8"
            ) as file:

                json.dump(
                    default_data,
                    file,
                    ensure_ascii=False,
                    indent=4
                )


# ============================================================
# JSON FUNCTIONS
# ============================================================

def read_json(filename, default=None):

    if default is None:
        default = []

    try:

        with open(
            filename,
            "r",
            encoding="utf-8"
        ) as file:

            return json.load(file)

    except (
        FileNotFoundError,
        json.JSONDecodeError
    ):

        return default


def write_json(filename, data):

    temporary_file = filename + ".tmp"

    with open(
        temporary_file,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            data,
            file,
            ensure_ascii=False,
            indent=4
        )

    os.replace(
        temporary_file,
        filename
    )


# ============================================================
# PASSWORD SECURITY
# ============================================================

def hash_password(password):

    salt = secrets.token_hex(16)

    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        100000
    )

    return salt + ":" + password_hash.hex()


def verify_password(password, stored_password):

    try:

        salt, original_hash = stored_password.split(":")

        password_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt.encode("utf-8"),
            100000
        )

        return secrets.compare_digest(
            password_hash.hex(),
            original_hash
        )

    except Exception:

        return False


# ============================================================
# ID GENERATOR
# ============================================================

def next_id(items):

    if not items:
        return 1

    return max(
        int(item.get("id", 0))
        for item in items
    ) + 1


# ============================================================
# HTML ESCAPING
# ============================================================

def escape(value):

    if value is None:
        return ""

    return html.escape(
        str(value),
        quote=True
    )


# ============================================================
# TEMPLATE LOADING
# ============================================================

def load_template(filename):

    path = os.path.join(
        TEMPLATE_DIR,
        filename
    )

    if not os.path.exists(path):

        return None

    try:

        with open(
            path,
            "r",
            encoding="utf-8"
        ) as file:

            return file.read()

    except OSError:

        return None


# ============================================================
# TEMPLATE RENDERING
# ============================================================

def render_template(
    filename,
    values=None
):

    template = load_template(
        filename
    )

    if template is None:

        return None

    if values:

        for key, value in values.items():

            template = template.replace(
                "{{" + key + "}}",
                str(value)
            )

    return template


# ============================================================
# BASIC FALLBACK PAGE
# ============================================================

def fallback_page(
    title,
    body,
    user=None
):

    username = ""

    if user:

        username = escape(
            user.get("username", "")
        )

    login_area = ""

    if user:

        login_area = f"""
        <a href="/dashboard">Dashboard</a>
        <a href="/write">Write</a>
        <a href="/saved">Saved</a>
        <a href="/logout">Logout</a>
        """

    else:

        login_area = """
        <a href="/login">Login</a>
        <a href="/register">Register</a>
        """

    return f"""
<!DOCTYPE html>

<html lang="en">

<head>

<meta charset="UTF-8">

<meta name="viewport"
      content="width=device-width, initial-scale=1.0">

<title>{escape(title)} | StoryVault</title>

<style>

body {{
    margin: 0;
    font-family: Arial, sans-serif;
    background: #f5f5f5;
    color: #111;
}}

nav {{
    background: #111;
    padding: 18px 7%;
}}

nav a {{
    color: white;
    text-decoration: none;
    margin-right: 20px;
}}

.logo {{
    font-size: 22px;
    font-weight: bold;
}}

.container {{
    width: 90%;
    max-width: 1100px;
    margin: 50px auto;
}}

.card {{
    background: white;
    border-radius: 14px;
    padding: 25px;
    margin-bottom: 20px;
}}

.button {{
    display: inline-block;
    padding: 12px 18px;
    background: #111;
    color: white;
    text-decoration: none;
    border-radius: 8px;
    border: none;
    cursor: pointer;
}}

input,
textarea,
select {{
    width: 100%;
    padding: 12px;
    margin: 7px 0 15px;
    border: 1px solid #ddd;
    border-radius: 8px;
    box-sizing: border-box;
}}

textarea {{
    min-height: 300px;
}}

</style>

</head>

<body>

<nav>

<a class="logo"
   href="/">
   StoryVault
</a>

{login_area}

</nav>

<div class="container">

{body}

</div>

</body>

</html>
"""


# ============================================================
# HTTP RESPONSE
# ============================================================

def send_html(
    handler,
    content,
    status=200
):

    if content is None:

        content = fallback_page(
            "Error",
            "<h1>Unable to load page.</h1>"
        )

    data = content.encode(
        "utf-8"
    )

    handler.send_response(
        status
    )

    handler.send_header(
        "Content-Type",
        "text/html; charset=utf-8"
    )

    handler.send_header(
        "Content-Length",
        str(len(data))
    )

    handler.end_headers()

    handler.wfile.write(
        data
    )


# ============================================================
# REDIRECT
# ============================================================

def redirect(
    handler,
    location
):

    handler.send_response(
        303
    )

    handler.send_header(
        "Location",
        location
    )

    handler.end_headers()


# ============================================================
# COOKIE / SESSION
# ============================================================

def get_session_id(handler):

    cookie_header = handler.headers.get(
        "Cookie",
        ""
    )

    if not cookie_header:
        return None

    for item in cookie_header.split(";"):

        item = item.strip()

        if item.startswith("session="):

            return item.split(
                "=",
                1
            )[1]

    return None


def get_current_user(handler):

    session_id = get_session_id(
        handler
    )

    if not session_id:
        return None

    sessions = read_json(
        SESSIONS_FILE,
        {}
    )

    user_id = sessions.get(
        session_id
    )

    if user_id is None:
        return None

    users = read_json(
        USERS_FILE,
        []
    )

    for user in users:

        if int(user.get("id", 0)) == int(user_id):

            return user

    return None


def create_session(
    handler,
    user_id
):

    sessions = read_json(
        SESSIONS_FILE,
        {}
    )

    session_id = secrets.token_urlsafe(
        32
    )

    sessions[session_id] = user_id

    write_json(
        SESSIONS_FILE,
        sessions
    )

    handler.send_response(
        303
    )

    handler.send_header(
        "Location",
        "/"
    )

    handler.send_header(
        "Set-Cookie",
        "session="
        + session_id
        + "; HttpOnly; Path=/"
    )

    handler.end_headers()


def destroy_session(handler):

    session_id = get_session_id(
        handler
    )

    sessions = read_json(
        SESSIONS_FILE,
        {}
    )

    if session_id:

        sessions.pop(
            session_id,
            None
        )

        write_json(
            SESSIONS_FILE,
            sessions
        )

    handler.send_response(
        303
    )

    handler.send_header(
        "Location",
        "/"
    )

    handler.send_header(
        "Set-Cookie",
        "session=deleted; "
        "Max-Age=0; "
        "HttpOnly; "
        "Path=/"
    )

    handler.end_headers()


# ============================================================
# FORM DATA
# ============================================================

def parse_form(handler):

    try:

        length = int(
            handler.headers.get(
                "Content-Length",
                "0"
            )
        )

    except ValueError:

        length = 0

    body = handler.rfile.read(
        length
    ).decode(
        "utf-8",
        errors="replace"
    )

    return urllib.parse.parse_qs(
        body,
        keep_blank_values=True
    )


def get_form_value(
    data,
    key
):

    values = data.get(
        key,
        [""]
    )

    if not values:
        return ""

    return values[0].strip()


# ============================================================
# URL PARSING
# ============================================================

def parse_url(path):

    parsed = urllib.parse.urlparse(
        path
    )

    query = urllib.parse.parse_qs(
        parsed.query
    )

    return (
        parsed.path,
        query
    )


# ============================================================
# HOME PAGE
# ============================================================

def home_page(
    handler,
    user,
    query=""
):

    stories = read_json(
        STORIES_FILE,
        []
    )

    users = read_json(
        USERS_FILE,
        []
    )

    public_stories = []

    for story in stories:

        if story.get(
            "status"
        ) != "published":

            continue

        if query:

            search_text = (
                str(
                    story.get(
                        "title",
                        ""
                    )
                )
                + " "
                +
                str(
                    story.get(
                        "description",
                        ""
                    )
                )
                + " "
                +
                str(
                    story.get(
                        "content",
                        ""
                    )
                )
                + " "
                +
                str(
                    story.get(
                        "language",
                        ""
                    )
                )
                + " "
                +
                str(
                    story.get(
                        "genre",
                        ""
                    )
                )
            ).lower()

            if query.lower() not in search_text:

                continue

        story_copy = dict(
            story
        )

        author_name = "Unknown"

        for account in users:

            if int(
                account.get(
                    "id",
                    0
                )
            ) == int(
                story.get(
                    "author_id",
                    0
                )
            ):

                author_name = account.get(
                    "username",
                    "Unknown"
                )

                break

        story_copy[
            "author_name"
        ] = author_name

        public_stories.append(
            story_copy
        )

    public_stories.sort(
        key=lambda item:
        item.get(
            "created_at",
            ""
        ),
        reverse=True
    )

    cards = ""

    for story in public_stories:

        cards += f"""

        <article class="card">

            <small>
                {escape(
                    story.get(
                        "language",
                        ""
                    )
                )}
                ·
                {escape(
                    story.get(
                        "genre",
                        ""
                    )
                )}
            </small>

            <h2>
                {escape(
                    story.get(
                        "title",
                        ""
                    )
                )}
            </h2>

            <p>
                {escape(
                    story.get(
                        "description",
                        ""
                    )
                )}
            </p>

            <p>
                By
                <strong>
                    @{escape(
                        story.get(
                            "author_name",
                            ""
                        )
                    )}
                </strong>
            </p>

            <a
                class="button"
                href="/story?id={
                    story.get("id", 0)
                }">

                Read Story

            </a>

        </article>

        """

    if not cards:

        cards = """
        <div class="card">

            <h2>
                No stories found
            </h2>

            <p>
                Be the first writer to publish
                a story on StoryVault.
            </p>

        </div>
        """

    body = f"""

    <div class="card">

        <h1>
            StoryVault
        </h1>

        <h2>
            Every story deserves a place to live.
        </h2>

        <p>
            Write, publish, discover and save
            stories in any language.
        </p>

        <a
            class="button"
            href="/write">

            Start Writing

        </a>

    </div>


    <div class="card">

        <form method="GET"
              action="/">

            <input
                name="q"
                value="{escape(query)}"
                placeholder="Search stories..."
            >

            <button
                class="button"
                type="submit">

                Search

            </button>

        </form>

    </div>


    <h1>
        Latest Stories
    </h1>


    {cards}

    """

    send_html(
        handler,
        fallback_page(
            "Home",
            body,
            user
        )
    )


# ============================================================
# REGISTER
# ============================================================

def register_page(
    handler,
    user,
    error=""
):

    if user:

        redirect(
            handler,
            "/"
        )

        return

    body = f"""

    <div class="card">

        <h1>
            Create Account
        </h1>

        {f'<p>{escape(error)}</p>' if error else ''}

        <form
            method="POST"
            action="/register">

            <label>
                Username
            </label>

            <input
                name="username"
                required
            >

            <label>
                Email
            </label>

            <input
                type="email"
                name="email"
                required
            >

            <label>
                Password
            </label>

            <input
                type="password"
                name="password"
                required
            >

            <label>
                Confirm Password
            </label>

            <input
                type="password"
                name="confirm"
                required
            >

            <button
                class="button"
                type="submit">

                Create Account

            </button>

        </form>

        <p>
            Already have an account?
            <a href="/login">
                Login
            </a>
        </p>

    </div>

    """

    send_html(
        handler,
        fallback_page(
            "Register",
            body
        )
    )


# ============================================================
# LOGIN
# ============================================================

def login_page(
    handler,
    user,
    error=""
):

    if user:

        redirect(
            handler,
            "/"
        )

        return

    body = f"""

    <div class="card">

        <h1>
            Login
        </h1>

        {f'<p>{escape(error)}</p>' if error else ''}

        <form
            method="POST"
            action="/login">

            <label>
                Username
            </label>

            <input
                name="username"
                required
            >

            <label>
                Password
            </label>

            <input
                type="password"
                name="password"
                required
            >

            <button
                class="button"
                type="submit">

                Login

            </button>

        </form>

        <p>
            New to StoryVault?
            <a href="/register">
                Create an account
            </a>
        </p>

    </div>

    """

    send_html(
        handler,
        fallback_page(
            "Login",
            body
        )
    )


# ============================================================
# WRITE PAGE
# ============================================================

def write_page(
    handler,
    user
):

    if not user:

        redirect(
            handler,
            "/login"
        )

        return

    body = """

    <div class="card">

        <h1>
            Write Your Story
        </h1>

        <form
            method="POST"
            action="/write">

            <label>
                Story Title
            </label>

            <input
                name="title"
                required
                placeholder="Enter your title"
            >

            <label>
                Description
            </label>

            <textarea
                name="description"
                style="min-height:120px"
                placeholder="Short description"
            ></textarea>

            <label>
                Language
            </label>

            <input
                name="language"
                required
                placeholder="English / తెలుగు / हिन्दी / ..."
            >

            <label>
                Genre
            </label>

            <input
                name="genre"
                required
                placeholder="Romance / Horror / Drama / ..."
            >

            <label>
                Story
            </label>

            <textarea
                name="content"
                required
                placeholder="Start writing..."
                style="
                    min-height:500px;
                    font-family:Georgia,serif;
                    font-size:18px;
                    line-height:1.8;
                "
            ></textarea>

            <button
                class="button"
                name="status"
                value="draft"
                type="submit">

                Save Draft

            </button>

            <button
                class="button"
                name="status"
                value="published"
                type="submit">

                Publish Story

            </button>

        </form>

    </div>

    """

    send_html(
        handler,
        fallback_page(
            "Write",
            body,
            user
        )
    )


# ============================================================
# CREATE STORY
# ============================================================

def create_story(
    handler,
    user,
    data
):

    if not user:

        redirect(
            handler,
            "/login"
        )

        return

    title = get_form_value(
        data,
        "title"
    )

    description = get_form_value(
        data,
        "description"
    )

    language = get_form_value(
        data,
        "language"
    )

    genre = get_form_value(
        data,
        "genre"
    )

    content = get_form_value(
        data,
        "content"
    )

    status = get_form_value(
        data,
        "status"
    )

    if status not in (
        "draft",
        "published"
    ):

        status = "draft"

    if not title or not content:

        send_html(
            handler,
            fallback_page(
                "Error",
                """
                <div class="card">

                    <h1>
                        Title and story are required.
                    </h1>

                    <a href="/write">
                        Go Back
                    </a>

                </div>
                """,
                user
            ),
            400
        )

        return

    stories = read_json(
        STORIES_FILE,
        []
    )

    now = datetime.now().isoformat(
        timespec="seconds"
    )

    story = {

        "id": next_id(
            stories
        ),

        "author_id": user["id"],

        "title": title,

        "description": description,

        "content": content,

        "language": language,

        "genre": genre,

        "status": status,

        "views": 0,

        "ai_score": 0,

        "ai_review": "",

        "ai_suggestions": [],

        "created_at": now,

        "updated_at": now

    }

    stories.append(
        story
    )

    write_json(
        STORIES_FILE,
        stories
    )

    redirect(
        handler,
        "/story?id="
        + str(story["id"])
    )


# ============================================================
# FIND STORY
# ============================================================

def find_story(
    story_id
):

    stories = read_json(
        STORIES_FILE,
        []
    )

    for story in stories:

        if int(
            story.get(
                "id",
                0
            )
        ) == int(story_id):

            return story

    return None


# ============================================================
# STORY PAGE
# ============================================================

def story_page(
    handler,
    user,
    story_id
):

    story = find_story(
        story_id
    )

    if not story:

        send_html(
            handler,
            fallback_page(
                "Not Found",
                """
                <div class="card">

                    <h1>
                        Story not found.
                    </h1>

                    <a href="/">
                        Home
                    </a>

                </div>
                """,
                user
            ),
            404
        )

        return

    if (
        story.get("status")
        != "published"
    ):

        if (
            not user
            or int(
                user["id"]
            )
            != int(
                story["author_id"]
            )
        ):

            send_html(
                handler,
                fallback_page(
                    "Private Story",
                    """
                    <div class="card">

                        <h1>
                            This story is not public.
                        </h1>

                    </div>
                    """,
                    user
                ),
                403
            )

            return

    # Increase views

    if not user or int(
        user["id"]
    ) != int(
        story["author_id"]
    ):

        stories = read_json(
            STORIES_FILE,
            []
        )

        for item in stories:

            if int(
                item["id"]
            ) == int(story_id):

                item["views"] = (
                    int(
                        item.get(
                            "views",
                            0
                        )
                    )
                    + 1
                )

                story = item

                break

        write_json(
            STORIES_FILE,
            stories
        )

    users = read_json(
        USERS_FILE,
        []
    )

    author = "Unknown"

    for account in users:

        if int(
            account["id"]
        ) == int(
            story["author_id"]
        ):

            author = account[
                "username"
            ]

            break

    likes = read_json(
        LIKES_FILE,
        []
    )

    saves = read_json(
        SAVES_FILE,
        []
    )

    like_count = 0
    save_count = 0

    for item in likes:

        if int(
            item.get(
                "story_id",
                0
            )
        ) == int(story_id):

            like_count += 1

    for item in saves:

        if int(
            item.get(
                "story_id",
                0
            )
        ) == int(story_id):

            save_count += 1

    liked = False
    saved = False

    if user:

        for item in likes:

            if (
                int(
                    item.get(
                        "story_id",
                        0
                    )
                )
                == int(story_id)
                and
                int(
                    item.get(
                        "user_id",
                        0
                    )
                )
                == int(
                    user["id"]
                )
            ):

                liked = True

                break

        for item in saves:

            if (
                int(
                    item.get(
                        "story_id",
                        0
                    )
                )
                == int(story_id)
                and
                int(
                    item.get(
                        "user_id",
                        0
                    )
                )
                == int(
                    user["id"]
                )
            ):

                saved = True

                break

    actions = ""

    if user:

        actions = f"""

        <form
            method="POST"
            action="/like"
            style="display:inline">

            <input
                type="hidden"
                name="story_id"
                value="{story_id}"
            >

            <button
                class="button"
                type="submit">

                {"Unlike" if liked else "Like"}

            </button>

        </form>


        <form
            method="POST"
            action="/save"
            style="display:inline">

            <input
                type="hidden"
                name="story_id"
                value="{story_id}"
            >

            <button
                class="button"
                type="submit">

                {"Remove Save" if saved else "Save"}

            </button>

        </form>

        """

    ai_section = ""

    if story.get(
        "ai_score",
        0
    ):

        suggestions_html = ""

        for suggestion in story.get(
            "ai_suggestions",
            []
        ):

            suggestions_html += (
                "<li>"
                + escape(suggestion)
                + "</li>"
            )

        ai_section = f"""

        <div class="card">

            <h2>
                AI Story Review
            </h2>

            <h1>
                {story["ai_score"]}/100
            </h1>

            <p>
                {escape(
                    story.get(
                        "ai_review",
                        ""
                    )
                )}
            </p>

            <h3>
                Suggestions
            </h3>

            <ul>
                {suggestions_html}
            </ul>

        </div>

        """

    author_tools = ""

    if (
        user
        and int(
            user["id"]
        )
        == int(
            story["author_id"]
        )
    ):

        author_tools = f"""

        <div class="card">

            <h2>
                Author Tools
            </h2>

            <form
                method="POST"
                action="/ai-review">

                <input
                    type="hidden"
                    name="story_id"
                    value="{story_id}"
                >

                <button
                    class="button"
                    type="submit">

                    Analyze With AI

                </button>

            </form>

        </div>

        """

    body = f"""

    <article class="card">

        <small>
            {escape(
                story.get(
                    "language",
                    ""
                )
            )}
            ·
            {escape(
                story.get(
                    "genre",
                    ""
                )
            )}
        </small>

        <h1>
            {escape(
                story.get(
                    "title",
                    ""
                )
            )}
        </h1>

        <p>
            {escape(
                story.get(
                    "description",
                    ""
                )
            )}
        </p>

        <p>
            By
            <strong>
                @{escape(author)}
            </strong>
        </p>

        <hr>

        <p>
            Views:
            {story.get("views", 0)}

            &nbsp;&nbsp;

            Likes:
            {like_count}

            &nbsp;&nbsp;

            Saves:
            {save_count}
        </p>

        <div>

            {actions}

        </div>

        <hr>

        <div style="
            white-space:pre-wrap;
            font-family:Georgia,serif;
            font-size:19px;
            line-height:2;
        ">

{escape(
    story.get(
        "content",
        ""
    )
)}

        </div>

    </article>


    {ai_section}

    {author_tools}

    """

    send_html(
        handler,
        fallback_page(
            story.get(
                "title",
                "Story"
            ),
            body,
            user
        )
    )


# ============================================================
# LIKE STORY
# ============================================================

def like_story(
    handler,
    user,
    story_id
):

    if not user:

        redirect(
            handler,
            "/login"
        )

        return

    if not find_story(
        story_id
    ):

        redirect(
            handler,
            "/"
        )

        return

    likes = read_json(
        LIKES_FILE,
        []
    )

    existing = None

    for item in likes:

        if (
            int(
                item.get(
                    "user_id",
                    0
                )
            )
            == int(
                user["id"]
            )
            and
            int(
                item.get(
                    "story_id",
                    0
                )
            )
            == int(story_id)
        ):

            existing = item

            break

    if existing:

        likes.remove(
            existing
        )

    else:

        likes.append(
            {
                "id": next_id(likes),
                "user_id": user["id"],
                "story_id": int(story_id),
                "created_at":
                    datetime.now().isoformat(
                        timespec="seconds"
                    )
            }
        )

    write_json(
        LIKES_FILE,
        likes
    )

    redirect(
        handler,
        "/story?id="
        + str(story_id)
    )


# ============================================================
# SAVE STORY
# ============================================================

def save_story(
    handler,
    user,
    story_id
):

    if not user:

        redirect(
            handler,
            "/login"
        )

        return

    if not find_story(
        story_id
    ):

        redirect(
            handler,
            "/"
        )

        return

    saves = read_json(
        SAVES_FILE,
        []
    )

    existing = None

    for item in saves:

        if (
            int(
                item.get(
                    "user_id",
                    0
                )
            )
            == int(
                user["id"]
            )
            and
            int(
                item.get(
                    "story_id",
                    0
                )
            )
            == int(story_id)
        ):

            existing = item

            break

    if existing:

        saves.remove(
            existing
        )

    else:

        saves.append(
            {
                "id": next_id(saves),
                "user_id": user["id"],
                "story_id": int(story_id),
                "created_at":
                    datetime.now().isoformat(
                        timespec="seconds"
                    )
            }
        )

    write_json(
        SAVES_FILE,
        saves
    )

    redirect(
        handler,
        "/story?id="
        + str(story_id)
    )


# ============================================================
# SAVED STORIES
# ============================================================

def saved_page(
    handler,
    user
):

    if not user:

        redirect(
            handler,
            "/login"
        )

        return

    saves = read_json(
        SAVES_FILE,
        []
    )

    stories = read_json(
        STORIES_FILE,
        []
    )

    saved_ids = []

    for item in saves:

        if int(
            item.get(
                "user_id",
                0
            )
        ) == int(
            user["id"]
        ):

            saved_ids.append(
                int(
                    item.get(
                        "story_id",
                        0
                    )
                )
            )

    cards = ""

    for story in stories:

        if int(
            story.get(
                "id",
                0
            )
        ) not in saved_ids:

            continue

        cards += f"""

        <div class="card">

            <h2>
                {escape(
                    story.get(
                        "title",
                        ""
                    )
                )}
            </h2>

            <p>
                {escape(
                    story.get(
                        "description",
                        ""
                    )
                )}
            </p>

            <a
                class="button"
                href="/story?id={
                    story.get("id", 0)
                }">

                Read

            </a>

        </div>

        """

    if not cards:

        cards = """

        <div class="card">

            <h2>
                No saved stories yet.
            </h2>

            <p>
                Save stories and they will appear here.
            </p>

        </div>

        """

    body = f"""

    <h1>
        Saved Stories
    </h1>

    {cards}

    """

    send_html(
        handler,
        fallback_page(
            "Saved",
            body,
            user
        )
    )


# ============================================================
# DASHBOARD
# ============================================================

def dashboard_page(
    handler,
    user
):

    if not user:

        redirect(
            handler,
            "/login"
        )

        return

    stories = read_json(
        STORIES_FILE,
        []
    )

    user_stories = []

    for story in stories:

        if int(
            story.get(
                "author_id",
                0
            )
        ) == int(
            user["id"]
        ):

            user_stories.append(
                story
            )

    total_views = 0

    for story in user_stories:

        total_views += int(
            story.get(
                "views",
                0
            )
        )

    likes = read_json(
        LIKES_FILE,
        []
    )

    total_likes = 0

    for like in likes:

        for story in user_stories:

            if int(
                like.get(
                    "story_id",
                    0
                )
            ) == int(
                story.get(
                    "id",
                    0
                )
            ):

                total_likes += 1

                break

    cards = ""

    for story in user_stories:

        cards += f"""

        <div class="card">

            <small>
                {escape(
                    story.get(
                        "status",
                        ""
                    )
                )}
            </small>

            <h2>
                {escape(
                    story.get(
                        "title",
                        ""
                    )
                )}
            </h2>

            <p>
                Views:
                {story.get("views", 0)}
            </p>

            <p>
                AI Score:
                {story.get("ai_score", 0)}/100
            </p>

            <a
                class="button"
                href="/story?id={
                    story.get("id", 0)
                }">

                Open

            </a>

        </div>

        """

    body = f"""

    <h1>
        Author Dashboard
    </h1>

    <div class="card">

        <h2>
            Statistics
        </h2>

        <p>
            Stories:
            <strong>
                {len(user_stories)}
            </strong>
        </p>

        <p>
            Views:
            <strong>
                {total_views}
            </strong>
        </p>

        <p>
            Likes:
            <strong>
                {total_likes}
            </strong>
        </p>

    </div>

    <h2>
        Your Stories
    </h2>

    {cards}

    """

    send_html(
        handler,
        fallback_page(
            "Dashboard",
            body,
            user
        )
    )


# ============================================================
# AI REVIEW
# ============================================================

def generate_ai_review(
    title,
    content,
    genre
):

    words = content.split()

    word_count = len(words)

    sentences = []

    for part in (
        content.replace(
            "!",
            "."
        ).replace(
            "?",
            "."
        ).split(".")
    ):

        if part.strip():

            sentences.append(
                part.strip()
            )

    sentence_count = max(
        len(sentences),
        1
    )

    score = 50

    # Length

    if word_count >= 100:
        score += 10

    if word_count >= 300:
        score += 10

    if word_count >= 700:
        score += 10

    # Title

    if len(title.strip()) >= 5:
        score += 5

    # Dialogue

    if '"' in content:

        score += 5

    # Paragraph structure

    paragraphs = [
        p for p in content.split("\n")
        if p.strip()
    ]

    if len(paragraphs) >= 3:

        score += 5

    # Sentence length

    average = (
        word_count /
        sentence_count
    )

    if 8 <= average <= 25:

        score += 5

    score = max(
        0,
        min(
            score,
            100
        )
    )

    if word_count < 100:

        review = (
            "The story has a starting point, "
            "but it needs more development. "
            "Consider expanding the characters, "
            "setting and central conflict."
        )

    elif word_count < 500:

        review = (
            "The story establishes a reasonable "
            "narrative foundation. Character "
            "development, conflict and emotional "
            "depth can be strengthened."
        )

    else:

        review = (
            "The story provides enough material "
            "for meaningful narrative development. "
            "Focus on pacing, character motivation "
            "and the impact of the ending."
        )

    suggestions = [
        "Strengthen the opening paragraph.",
        "Give important characters clear motivations.",
        "Develop the central conflict.",
        "Use stronger transitions between scenes.",
        "Make the ending provide a satisfying payoff."
    ]

    return (
        score,
        review,
        suggestions
    )


def perform_ai_review(
    handler,
    user,
    story_id
):

    if not user:

        redirect(
            handler,
            "/login"
        )

        return

    stories = read_json(
        STORIES_FILE,
        []
    )

    target = None

    for story in stories:

        if int(
            story.get(
                "id",
                0
            )
        ) == int(story_id):

            target = story

            break

    if not target:

        redirect(
            handler,
            "/"
        )

        return

    if int(
        target.get(
            "author_id",
            0
        )
    ) != int(
        user["id"]
    ):

        send_html(
            handler,
            fallback_page(
                "Forbidden",
                """
                <div class="card">

                    <h1>
                        You are not the author
                        of this story.
                    </h1>

                </div>
                """,
                user
            ),
            403
        )

        return

    score, review, suggestions = (
        generate_ai_review(
            target.get(
                "title",
                ""
            ),
            target.get(
                "content",
                ""
            ),
            target.get(
                "genre",
                ""
            )
        )
    )

    target[
        "ai_score"
    ] = score

    target[
        "ai_review"
    ] = review

    target[
        "ai_suggestions"
    ] = suggestions

    target[
        "updated_at"
    ] = datetime.now().isoformat(
        timespec="seconds"
    )

    write_json(
        STORIES_FILE,
        stories
    )

    redirect(
        handler,
        "/story?id="
        + str(story_id)
    )


# ============================================================
# REQUEST HANDLER
# ============================================================

class StoryVaultHandler(
    http.server.BaseHTTPRequestHandler
):


    def log_message(
        self,
        format_string,
        *args
    ):

        print(
            "%s - %s"
            % (
                self.address_string(),
                format_string % args
            )
        )


    # ========================================================
    # GET
    # ========================================================

    def do_GET(self):

        path, query = parse_url(
            self.path
        )

        user = get_current_user(
            self
        )


        # HOME

        if path == "/":

            search = ""

            if "q" in query:

                search = query[
                    "q"
                ][0]

            home_page(
                self,
                user,
                search
            )

            return


        # REGISTER

        if path == "/register":

            register_page(
                self,
                user
            )

            return


        # LOGIN

        if path == "/login":

            login_page(
                self,
                user
            )

            return


        # LOGOUT

        if path == "/logout":

            destroy_session(
                self
            )

            return


        # WRITE

        if path == "/write":

            write_page(
                self,
                user
            )

            return


        # STORY

        if path == "/story":

            try:

                story_id = int(
                    query.get(
                        "id",
                        ["0"]
                    )[0]
                )

            except (
                ValueError,
                TypeError
            ):

                story_id = 0

            story_page(
                self,
                user,
                story_id
            )

            return


        # SAVED

        if path == "/saved":

            saved_page(
                self,
                user
            )

            return


        # DASHBOARD

        if path == "/dashboard":

            dashboard_page(
                self,
                user
            )

            return


        # STATIC FILES

        if path.startswith(
            "/static/"
        ):

            self.serve_static(
                path
            )

            return


        # 404

        send_html(
            self,
            fallback_page(
                "404",
                """
                <div class="card">

                    <h1>
                        404
                    </h1>

                    <p>
                        Page not found.
                    </p>

                    <a
                        class="button"
                        href="/">

                        Home

                    </a>

                </div>
                """,
                user
            ),
            404
        )


    # ========================================================
    # POST
    # ========================================================

    def do_POST(self):

        path, query = parse_url(
            self.path
        )

        data = parse_form(
            self
        )

        user = get_current_user(
            self
        )


        # REGISTER

        if path == "/register":

            self.handle_register(
                data
            )

            return


        # LOGIN

        if path == "/login":

            self.handle_login(
                data
            )

            return


        # WRITE

        if path == "/write":

            create_story(
                self,
                user,
                data
            )

            return


        # LIKE

        if path == "/like":

            try:

                story_id = int(
                    get_form_value(
                        data,
                        "story_id"
                    )
                )

            except ValueError:

                story_id = 0

            like_story(
                self,
                user,
                story_id
            )

            return


        # SAVE

        if path == "/save":

            try:

                story_id = int(
                    get_form_value(
                        data,
                        "story_id"
                    )
                )

            except ValueError:

                story_id = 0

            save_story(
                self,
                user,
                story_id
            )

            return


        # AI REVIEW

        if path == "/ai-review":

            try:

                story_id = int(
                    get_form_value(
                        data,
                        "story_id"
                    )
                )

            except ValueError:

                story_id = 0

            perform_ai_review(
                self,
                user,
                story_id
            )

            return


        send_html(
            self,
            fallback_page(
                "404",
                "<h1>Page not found.</h1>",
                user
            ),
            404
        )


    # ========================================================
    # REGISTER HANDLER
    # ========================================================

    def handle_register(
        self,
        data
    ):

        username = get_form_value(
            data,
            "username"
        )

        email = get_form_value(
            data,
            "email"
        )

        password = get_form_value(
            data,
            "password"
        )

        confirm = get_form_value(
            data,
            "confirm"
        )


        if not username or not email or not password:

            register_page(
                self,
                None,
                "All fields are required."
            )

            return


        if password != confirm:

            register_page(
                self,
                None,
                "Passwords do not match."
            )

            return


        if len(username) < 3:

            register_page(
                self,
                None,
                "Username must contain at least 3 characters."
            )

            return


        users = read_json(
            USERS_FILE,
            []
        )


        for user in users:

            if (
                user.get(
                    "username",
                    ""
                ).lower()
                == username.lower()
            ):

                register_page(
                    self,
                    None,
                    "Username already exists."
                )

                return


            if (
                user.get(
                    "email",
                    ""
                ).lower()
                == email.lower()
            ):

                register_page(
                    self,
                    None,
                    "Email already exists."
                )

                return


        user = {

            "id": next_id(
                users
            ),

            "username": username,

            "email": email,

            "password": hash_password(
                password
            ),

            "created_at":
                datetime.now().isoformat(
                    timespec="seconds"
                )

        }


        users.append(
            user
        )

        write_json(
            USERS_FILE,
            users
        )


        create_session(
            self,
            user["id"]
        )


    # ========================================================
    # LOGIN HANDLER
    # ========================================================

    def handle_login(
        self,
        data
    ):

        username = get_form_value(
            data,
            "username"
        )

        password = get_form_value(
            data,
            "password"
        )

        users = read_json(
            USERS_FILE,
            []
        )

        for user in users:

            if (
                user.get(
                    "username",
                    ""
                ).lower()
                == username.lower()
            ):

                if verify_password(
                    password,
                    user.get(
                        "password",
                        ""
                    )
                ):

                    create_session(
                        self,
                        user["id"]
                    )

                    return

                break


        login_page(
            self,
            None,
            "Invalid username or password."
        )


    # ========================================================
    # STATIC FILE SERVER
    # ========================================================

    def serve_static(
        self,
        url_path
    ):

        relative_path = urllib.parse.unquote(
            url_path[
                len("/static/"):
            ]
        )

        relative_path = os.path.normpath(
            relative_path
        )

        if (
            relative_path.startswith("..")
            or os.path.isabs(relative_path)
        ):

            send_html(
                self,
                "<h1>403 Forbidden</h1>",
                403
            )

            return


        file_path = os.path.join(
            STATIC_DIR,
            relative_path
        )

        if not os.path.isfile(
            file_path
        ):

            send_html(
                self,
                "<h1>404 Not Found</h1>",
                404
            )

            return


        extension = os.path.splitext(
            file_path
        )[1].lower()


        content_types = {

            ".css":
                "text/css; charset=utf-8",

            ".js":
                "application/javascript; charset=utf-8",

            ".html":
                "text/html; charset=utf-8",

            ".json":
                "application/json; charset=utf-8",

            ".png":
                "image/png",

            ".jpg":
                "image/jpeg",

            ".jpeg":
                "image/jpeg",

            ".svg":
                "image/svg+xml",

            ".ico":
                "image/x-icon"

        }


        content_type = content_types.get(
            extension,
            "application/octet-stream"
        )


        try:

            with open(
                file_path,
                "rb"
            ) as file:

                data = file.read()

        except OSError:

            send_html(
                self,
                "<h1>500 Internal Server Error</h1>",
                500
            )

            return


        self.send_response(
            200
        )

        self.send_header(
            "Content-Type",
            content_type
        )

        self.send_header(
            "Content-Length",
            str(len(data))
        )

        self.end_headers()

        self.wfile.write(
            data
        )


# ============================================================
# SERVER START
# ============================================================

def main():

    create_data_files()

    print()
    print("=" * 60)
    print("                 STORYVAULT")
    print("=" * 60)
    print()
    print("Python server starting...")
    print()
    print(
        "Open in browser:"
    )
    print(
        "http://127.0.0.1:8000"
    )
    print()
    print("Technology:")
    print("Python Standard Library")
    print("HTML")
    print("CSS")
    print("JavaScript")
    print("JSON storage")
    print()
    print("No Django")
    print("No Flask")
    print("No SQL")
    print("No external packages")
    print()
    print("Press CTRL+C to stop.")
    print()
    print("=" * 60)


    class ReusableTCPServer(
        socketserver.ThreadingTCPServer
    ):

        allow_reuse_address = True


    with ReusableTCPServer(
        (
            HOST,
            PORT
        ),
        StoryVaultHandler
    ) as server:

        try:

            server.serve_forever()

        except KeyboardInterrupt:

            print()
            print(
                "StoryVault server stopped."
            )


# ============================================================
# RUN
# ============================================================

if __name__ == "__main__":

    main()