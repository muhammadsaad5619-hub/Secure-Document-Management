# Identifier manipulation by hand (Burp Suite or browser DevTools)

[Member B: Auth & Access Control] Manual version of attack demo #2
(`demos/demo_id_manipulation.py`). Use it to take the screenshots for the
test report.

**Scope:** only your own app on `http://127.0.0.1:5000`, with the fake seeded
accounts. Do not point these steps at any system you do not own.

## 0. Prepare

```
python seed.py --reset
python run.py
```

Every seeded account uses the password `Test@12345`.

You need two document ids. Sign in as **alice** in a normal browser window and
open each document. The id is the last part of the address bar:

| Document | Who may read it | Write its id here |
|---|---|---|
| `project_plan_FAKE.txt` | alice, bob (viewer) | `SHARED_ID` = |
| `salary_sheet_FAKE.txt` | alice only | `PRIVATE_ID` = |

Sign alice out again.

## Option A: Burp Suite Community

1. Open Burp, go to **Proxy > Intercept**, and click **Open browser**. Burp's
   built-in browser is already configured to send traffic through the proxy.
2. Leave **Intercept off**. In Burp's browser open `http://127.0.0.1:5000`
   and sign in as **bob**.
3. Click `project_plan_FAKE.txt` under *Shared with me*. The page loads and
   shows **Integrity verified**. *Screenshot 1: bob's allowed request.*
4. Turn **Intercept on**. Reload the page. Burp holds the request:

   ```
   GET /documents/SHARED_ID HTTP/1.1
   Host: 127.0.0.1:5000
   Cookie: session=...
   ```

5. In the request, replace `SHARED_ID` with `PRIVATE_ID`. Leave the cookie
   unchanged: this is still bob's valid session. *Screenshot 2: the edited
   request.*
6. Click **Forward**, then turn Intercept off. The browser shows
   **404 Not found**. *Screenshot 3: the denied response.*
7. Repeat with **Repeater** to show several attempts quickly: in
   **Proxy > HTTP history** right-click the request, **Send to Repeater**,
   then try each of these paths and press **Send**:

   | Path | Expected status |
   |---|---|
   | `/documents/SHARED_ID` | 200 |
   | `/documents/PRIVATE_ID` | 404 |
   | `/documents/PRIVATE_ID/download` | 404 |
   | `/documents/00000000-0000-4000-8000-000000000000` | 404 |
   | `/documents/1` | 404 |

   *Screenshot 4: Repeater with the 404 response.*

8. Try a state-changing request. In bob's browser, with Intercept on, there is
   no delete button to click (bob is a viewer), so build the request in
   Repeater: change the first line to
   `POST /documents/PRIVATE_ID/delete HTTP/1.1`, add the header
   `Content-Type: application/x-www-form-urlencoded`, and send it with an empty
   body. Expected: **400** (no CSRF token). Now copy a real `csrf_token` value
   from the HTML of any page bob has open and send the body
   `csrf_token=<value>`. Expected: **404**. Both layers refused the request.

## Option B: Browser DevTools (no extra software)

1. Sign in as **bob** and open `project_plan_FAKE.txt`.
2. Press **F12**, open the **Network** tab, and reload. Select the request
   `SHARED_ID` and note status **200**. *Screenshot 1.*
3. Open the **Console** tab and run (paste your real private id):

   ```js
   fetch("/documents/PRIVATE_ID").then(r => console.log("status", r.status))
   ```

   The console prints `status 404`, and the Network tab shows the request in
   red. *Screenshot 2.* The request carried bob's session cookie
   automatically, so this is the same attack as editing the URL.
4. Simplest variant: edit the id in the address bar and press Enter.
   Expected: the **404 Not found** page. *Screenshot 3.*

## Show the evidence in the audit log

1. Sign in as **admin** and open **Audit log**.
2. Filter: *Username* `bob`, *Action* `PERMISSION_DENIED`, then
   **Apply filter**.
3. Each manipulated request has a row with result **DENIED**, the document id
   bob asked for, and `action=read; no access to document`. After three
   denials within ten minutes the rows are highlighted and bob appears under
   **Suspicious activity** on the *Users* page. *Screenshot 5.*

## What to say in the viva

- The id in the URL is only a *name* for the document. The decision is made
  on the server by `@authorize` in `app/authz.py`, which looks up the
  `document_acl` row for (current user, document id) on every request.
- A document that exists but is not shared, and an id that does not exist,
  both return 404 with the same page, so ids cannot be probed.
- Even if this check had a bug, bob holds no wrapped DEK for the private
  document (`wrapped_keys` has no row for him), so the server could not
  decrypt it in his session.
