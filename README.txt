Vettri Namadhey app  (version 2026.11.31)

TWO ADMINS
config.js lists the approved admin emails (only these can log in on the Admin tab):
  admins:["aishusk2006@gmail.com","bsmanojprabaharan2001@gmail.com"]
Each admin sets their OWN password the first time they log in (Admin tab). To change who can be admin, edit config.js on GitHub
(pencil icon), then Commit. The old single admin account in the database is no longer used (this is the "reset").

DATABASE
config.js also holds your Firebase Realtime Database link (rtdb). Firebase rules: see firebase_rules.json.

UPLOAD
GitHub > Add file > Upload files > drag EVERYTHING (including the data and sheets folders) > Commit changes.
Do not upload content.json if you have added your own notes / live classes.

NOTE: students who signed up before may show "-" for mobile/email (their details were protected with the old admin key).
New sign-ups are readable by both admins.

RECOVERING DETAILS OF STUDENTS WHO SIGNED UP BEFORE THE TWO-ADMIN UPDATE
After uploading this version, log in as an approved admin (Admin tab). If some students show locked details, a card
"Recover old student details" appears in the Admin page. Enter the password of the person who FIRST logged in as admin
on this app before the update. Details are then unlocked for both admins.
IMPORTANT: before recovering, do NOT delete the 'admin' row or the 'adminkeys' rows in Firebase.

LOCKED STUDENT DETAILS - WHAT THE ADMIN PAGE TELLS YOU
- "Ask the other admin": the student signed up while only the other admin had logged in. The other admin opens the Admin page once; then refresh.
- "Signed up before the two-admin update": enter the first admin's old password to unlock. If that does not work, the old key was replaced
  and the details cannot be recovered. Use "Remove these students" so they can sign up again (their scores are removed too).

NEW IN 2026.11.20
1. TEST SCHEDULE: Admin page > "Schedule tests": set when each test opens and closes (date + time). Outside that time students cannot
   start it; a test in progress submits itself at the closing time. Leave a time empty for no limit on that side. Admins are never locked out.
2. NOTES UPLOAD: Admin page > Add a note > attach a PDF / image / document (up to 4 MB). Needs the Firebase database.
   IMPORTANT: in Firebase > Realtime Database > Rules, paste the contents of firebase_rules.json again (it adds "files") and Publish.
3. New app logo (peacock and golden pen).

NEW IN 2026.11.21 - ADMIN CAN SEE WHICH OPTION EACH STUDENT MARKED
Admin page > "Check a student's answers" (choose student + test), or the "👁 Answers" button in a student's score cell.
Shows every question with the student's marked option, the correct option, Correct / Wrong / Not answered, filters, and
whether the test is submitted or still in progress. Works for all built-in tests and for quizzes you created.
Needs the Firebase database (answers are saved there a few seconds after each click). No new Firebase rules are needed.

NEW IN 2026.11.22: the app is now called "Vettri Namadhey" with the new peacock-and-rooster logo. Icons: logo-192.png, logo-512.png, logo-maskable-512.png, apple-touch-icon.png.
If phones still show the old icon/name, remove the app from the home screen and add it again (phones cache the icon).
The old icon-192.png / icon-512.png files are no longer used; you may delete them from GitHub.

NEW IN 2026.11.23 - ADMIN APPROVES NEW STUDENTS
A student who signs up is told "Please wait for the admin to approve it" and cannot login yet.
The admin sees a "🔔 Admin (N new)" button and, inside the Admin page, a card "New students waiting for approval"
with Approve / Reject / Approve all. After approval the student can login (then give them test access as usual).
Students who signed up before this update are treated as already approved.

NEW IN 2026.11.24 - EXAM RULES
- Once a student picks an option it is FINAL (cannot be changed, no clear button), even after refresh.
- The Submit button stays disabled until EVERY question has an answer ("Do not know" counts as attended). Time-up still submits automatically.
- No retake without the admin: in Admin page > student's score cell, press "Allow retake". The student then sees a Retake button once; it is used up after one retake.

NEW IN 2026.11.25 - TESTS IN FOLDERS
- Student home screen shows folders (tap to open) with their tests inside. General Tamil units I-VII are grouped automatically.
- Admin page > Manage tests: type a folder name next to any test (or empty to remove it from a folder).
- Admin page > Create / upload a quiz: pick several quiz files at once (each file becomes a quiz named after the file) or press
  "Upload a whole folder" (computer only; the folder name becomes the folder). Optionally type a Folder name first.
No new Firebase rules are needed.

NEW IN 2026.11.26 - PROFILE PAGE
Top bar now shows Tests and 👤 Profile. The Profile page shows the student's name, email and role, with the Log out button
INSIDE the profile card and the Change password card BELOW it. (Admins keep a Log out button in the top bar as well.)
Also fixed: the top bar no longer shows on the login screen (a "Check for updates" button is on the login card instead).

NEW IN 2026.11.27: Log out is now ONLY inside the Profile page for everyone (admins too). The top-bar button 'Check for updates' is shortened to '🔄 Updates'.

NEW IN 2026.11.28: Notes (📝) and Live (🎥, with a count of upcoming/live classes) are buttons in the top bar next to Tests. The Check for updates button moved into the Profile page (App version card, below Change password).

NEW IN 2026.11.29: the Admin page is now a set of tap-to-open sections (Student results, Check a student's answers, Email OTP, Test schedule, Manage tests, Notes & Live classes, Create / upload a quiz). They start closed and opening one closes the others. New students waiting for approval stay visible at the top. The line of text under the logo was removed.

NEW IN 2026.11.30
1. RENAME TESTS: Admin page > Manage tests > "✏️ Rename" next to any test (uploaded quizzes and the built-in ones). Save, or Cancel.
   Saving an empty name restores the original name. The question count "(N Q)" is added automatically; a "(100 Q)" typed in a file name is cleaned.
2. PAUSE THE TIMER: students get a "⏸ Pause timer" button in a test. While paused the clock stops and the questions are hidden.
   Admin page > Timer pause: set the total minutes a student may pause per test (default 15; 0 switches pausing off).
   The pause is saved, so it stays paused after a refresh. When the pause time runs out the test resumes by itself.
   A test's scheduled closing time still applies (pausing never extends past it).

NEW IN 2026.11.31
1. MY DETAILS: Profile page > "✏️ My details" (students). First name, last name, mobile (required) and city, qualification, exam (optional).
   Stored encrypted: only the student and the admin can read them. The admin sees them under Student results.
   Students whose details are missing ("-") can simply fill the form again.
2. FILE UPLOAD MESSAGES: if a note's file cannot be uploaded, the app now says exactly why:
   - "Firebase refused the file" = the rules in Firebase do not include the "files" line. Firebase > Realtime Database > Rules >
     paste the contents of firebase_rules.json > Publish.
   - "too big" = choose a smaller file (under 3 MB).
