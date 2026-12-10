# Ledger: your private spending tracker

## Put it on your iPhone (about 5 minutes, one time)

1. **Make a free GitHub account** at github.com (skip this if you already have one).
2. **Create a repository.** Click **+ → New repository** and name it `ledger`. Leave it **Public**, because free hosting
   requires that. Only this app's code becomes public. Your spending never goes anywhere near GitHub.
   Click **Create repository**.
3. **Upload the files.** On the new repo page, click **"uploading an existing file"**. Unzip this download and drag
   *everything inside* the `Ledger app` folder (the `icons` and `vendor` folders plus all the other files) onto the page.
   Click **Commit changes**.
4. **Turn on hosting.** Go to **Settings → Pages**. Under "Branch", choose **main** and **/ (root)**, then click **Save**.
   About a minute later your link appears: `https://YOUR-USERNAME.github.io/ledger/`
5. **Install it.** On your iPhone, open that link in **Safari**, then tap **Share → Add to Home Screen → Add**.
6. **Open Ledger from the home screen icon** and create your 6-digit passcode.

## Good to know

- **Always open it from the home screen icon.** On iPhone, the Safari tab and the home screen app each keep their own
  separate storage.
- **Deleting the home screen icon deletes all the data.** There are no backups, by your choice.
- **A forgotten passcode can't be reset.** Nobody can recover the data, and that is what keeps it private. After 5 wrong
  tries, the app makes you wait before you can try again.
- **Receipt reading runs on your phone.** The first time you use it, the app downloads its ~7 MB reader from your
  own GitHub page. After that it works offline.
- **Updating the app:** upload the changed files to the same repo the same way. The phone picks up the new version the
  next time you open the app, and your data stays where it is.

## How it keeps your data private

- Everything you enter, and every receipt photo, is encrypted (AES-256) using your passcode before it's saved.
- The app is blocked from connecting to any server, and it has no accounts, analytics or tracking.
- Receipt photos are re-saved without their hidden location data.
- It hides the screen when you switch apps, and locks after 1 minute away (adjustable in Settings) or 5 minutes idle.

One honest limit: a 6-digit code is strong against someone picking up your phone. A determined expert who copied
the app's raw storage off your phone could eventually guess it. Your iPhone's own passcode and encryption protect
against that case, so keep a strong iPhone passcode too.
