# Using Kinfold

Kinfold shows your family where everyone is, on your family's own server. Everything you share is encrypted on your phone for your family's phones only. The server passes it on, and can't read it: it never sees where anyone is, what anyone is called or what anyone writes.

This guide is for the people in a family. Whoever runs the family's server has their own guide, [Running a Kinfold server](running-a-server.md).

The two apps work the same way. Most screens are under **More**, at the top of the home screen.

## Getting in

Kinfold needs your phone to have a passcode or screen lock before you set up, join, add the phone to your account or use a recovery kit. It keeps your account's key behind that lock, so that only you can add a phone, make a recovery kit or agree to join a family. Without one, the first screen asks you to set it. If you later remove the lock, the phone deletes that key: it still sees and shares with your family, but to add a device or make a kit you then use another of your phones, or replace the key.

### The first phone

Whoever runs the server makes a setup code for the first phone. It is a QR code, with the same code as text beginning `KFS0`. On that phone, open Kinfold, choose **Set up a new family**, and scan the code or type it. Give your name and the family's name, which are encrypted like everything else. You are now the family's first member and its admin.

### Joining a family

An admin invites each person:

1. The admin taps **Invite** and chooses **An adult** or **A teen**. For a teen, they first choose the teen's guardians, the day the teen settings end, and whether to hear of speeding and phone use in the car. The phone shows a QR code. It works once, for 24 hours.
2. On the new phone, open Kinfold, choose **Join a family**, and scan the code. Before anything is sent, the phone shows what you are agreeing to: the family's name, who invited you, and whether you join as an adult or as a teen with guardians and rules.
3. Both phones then show the same long safety code. The admin checks that the two match, and taps **Let them in**. If they don't match, they tap **Decline**: someone other than the person they invited is trying to get in.

If the admin's phone says under the code that the invite won't work on a new phone yet, or the new phone says the invite carries no registration token, the server isn't set up to let people in with invites yet. Ask whoever runs it to turn on member tokens, then end the invite and make a new one.

Kinfold takes codes only from its own camera scanner or the keyboard, never from a link or another app.

### Comparing safety codes later

Everyone in the family has a safety code with everyone else. Your family › **Safety code**, under the person's name, shows it, and their phone shows the same one under yours. Compare the two when you're together or on a video call. The same code means that nobody, the server included, has put a key of their own between you.

The code changes when either of you replaces their account's key, as after losing a phone. Kinfold tells you, and **Compare safety codes** under that alert opens the new one. If nobody in fact replaced a key, or the codes still differ once both phones have been online, don't rely on what you see from each other until you have found out why.

### Your other phones, tablets and a web browser

Your family › **Add a phone or tablet** shows a code for a minute or two. On the new device, choose **Add this phone to my account** and scan it. Both screens show six digits. If they match, tap **They match: add it** and confirm with your fingerprint, face or screen lock. The new device needs no invite, and the family sees it as yours.

If your server offers the family web map, a family's admins can allow web browsers in Your family › **Web browsers**. Then anyone in the family can open the web map in a browser on a computer and add it from their phone with Your family › **Add a web browser**. A browser can see the family but can't change who is in it. It can't make invites.

### If you lose your phone

Make a recovery kit while you still have your phone: Your family › **Make a recovery kit**. Print it and keep it somewhere safe. It holds what's needed to make a new phone yours, so treat it like a key to your house. Tap **Done** once you have the paper. If Kinfold closes before that, it tells you that the kit isn't finished: if you printed it, tap **I have it**; if not, make a new one.

On a new phone, choose **Use a recovery kit** and scan it with the camera: a kit can't be typed in. The phone first shows what your server says about your family: how many people are in it, the day each joined, and your own devices. Check it before you go on. If it still counts someone who was taken out, or shows a family you left, your server is showing an old list. You can leave out a family you left. The phone then asks whether your old phones are lost. If you say yes, they are taken out of the family. Everyone is told.

Your new phone then waits until the other phones in your family have confirmed that list. They do it by themselves, mostly within half an hour, and later if one is off. Until then your phone sends no location, messages or check-ins. An SOS still goes to everyone in the family. It tells you when it is done. If someone's phone stays off, check with your family that the people and devices in Your family are right, and then choose **Send without waiting**.

Make a new kit, and destroy the old paper, whenever someone was taken out of your family or you left one. Your family says so when it's time.

After a phone is lost or a kit was used, replace your account's key: Your family › **Replace your account's key**. The lost phone and the old kit stop working, and your safety code changes. The family is told. If the lost phone is still in the family, because your phone couldn't take it out yet, Your family says so, and the key can be replaced once it is gone.

## Sharing your location

### Turning it on

Kinfold asks for your location, to share it in the background. On Android, choose **Allow all the time**. On iPhone, choose **Allow While Using App**, and then **Change to Always Allow** when iOS asks.

On Android, Sharing health has **Turn sharing off** and **Turn sharing on**; on iPhone, Settings has **Share my location**. Your family is told when you turn it off. While sharing is on, Android shows a notification that says so.

**Sharing health**, under More on Android, lists everything sharing needs, in green or red: location, precise location, notifications, battery optimization, battery saver, background activity and the connection to your server. Tap anything red to fix it. On some phones, notably Samsung's, Kinfold must also be kept out of "sleeping apps".

On iPhone, the home screen says when Kinfold may not notify you, or may use your location only while it's open or not at all. **Open Settings** goes to where you can change it.

### While you don't share

Sharing is what keeps Kinfold running when you close it. With sharing off, whether an SOS or a message from your family reaches you while Kinfold is closed depends on your phone:

- **On Android**, Kinfold asks whether to **stay connected**. If you say yes, it keeps a connection to your server, never sends your location over it, and everything still rings at once. Android shows a small notification that says you're connected and not sharing. If you say no, the phone looks for news about every 15 minutes, so you may hear of an SOS that much later, or not until you open Kinfold if battery optimization is still on for it. Sharing health says which of these your phone does, and has the switch.
- **On iPhone**, Apple's notifications wake the phone, if whoever runs your server has set them up. If not, Kinfold says so on the home screen, and you hear of an SOS or a message when you next open it.

### How precisely you share

In Settings, choose:

- **Exact**: your family sees where you are.
- **Approximate**: your family sees only a square about 2 km across, at most every 15 minutes. No speed, no direction, no path.
- **Paused**: your family sees that you've paused, and nothing else.

Your family sees which you chose, at once. **Your schedule**, under it, pauses or goes approximate by itself at times you set, such as every weeknight. A teen's guardians set the teen's rules instead (see "Teens and guardians").

### Live updates

**Refresh** on someone asks their phone for an update every few seconds for two minutes. Their phone answers only while they share exactly, and at most once a minute for each person asking. Settings › **Who asked for live updates** lists every time someone asked you.

### When your phone goes quiet

Kinfold asks once: **Tell your family if your phone goes quiet?** If you say yes, the other adults are told when your phone hasn't been heard from for an hour, for example because its battery ran out. You can turn it off in Settings › **Silence alerts**.

## Seeing your family

The home screen's map shows each person's latest position, with their initials, how long ago it was taken, and their battery. Tap someone for their history: each day back as far as your phone keeps it, with where they stayed and how they moved between. Your phone keeps 7 days by default. Settings › **History** offers 1 to 30. The history is on your phone only. The server keeps none, so days when your phone was off are missing.

**Directions**, on a person's history or a place, opens the maps app you choose with that point. The maps app gets the point and nothing else: no name.

**Map of your area** downloads your region's map to your phone once. After that, the map is drawn from your phone, so nobody learns where you look. The map follows your phone's dark mode.

### The home-screen widget

Add Kinfold's **Family** widget to your home screen. It shows up to four people with where they are and when, anyone in an SOS first, and a **Check in** button. While names are hidden in notifications (see "Notifications and your lock screen"), it shows no one, because anyone holding your phone can see your home screen.

## Places

**Places** lists your family's places, such as home and school, each with its size. Add one where you are, or anywhere by a long press on the map. Where your server offers it, **Find an address** looks one up by name. The words you type go to your server, and the screen says so.

For each place, choose whether your phone tells you when people arrive and leave. At the bottom, choose what your family is told of your own arrivals. A teen's phone always tells.

**Add a check** ("not there by") alerts you if someone isn't at a place by a time, such as a child at school by 9:00 on weekdays. The check stays on your phone. Nobody else knows about it, and it sends nothing.

## Home Assistant

If your family uses [Home Assistant](https://www.home-assistant.io/) to run the house, it can know who's home, for things like turning the lights on when someone arrives. It never sees where anyone is.

The Kinfold integration for Home Assistant isn't out yet. The apps and the server are ready for it, and this is how it will work.

1. A family admin turns it on in Your family › **Home Assistant**. Everyone's phones, tablets and browsers need an up-to-date Kinfold first; the screen names anyone who still has to update. Whoever runs your server has to allow it too.
2. Whoever owns the Home Assistant adds it from their phone with Your family › **Add Home Assistant**, scans the code Home Assistant shows, and checks that both show the same six digits.
3. Under Your devices, they choose where it is, such as Home, from the family's places.

Then each person's phone asks them, once: may Home Assistant know when you're at Home? Nobody can say yes for someone else, a teen's guardians included. If you say yes, it hears only whether you're at that place or away, when that changed and, unless you untick it, your name. Your phone tells it right away when you arrive or leave, and otherwise every 15 minutes or so. While you're paused, sharing approximately, or with location off, it hears "unknown".

If the place is moved or made bigger or smaller, or the owner picks another place, your phone asks again. Settings › **Home Assistant** lists every Home Assistant that hears about you, each with **Stop**. Removing a Home Assistant from the family needs no new family key, since it never had one.

## Staying safe

### Check in

**Check in** sends where you are now to the whole family, with a note if you want, and their phones show a notification. It sends your exact position, even while you share approximately or have paused.

### Asking someone to check in

On someone's history, **Ask *their name* to check in** shows a notification on their phones and tablets saying you asked. Their phone sends nothing because of it: tapping the notification opens **Check in**, and they choose whether to send it. You can ask the same person once every 10 minutes and six times a day, and an ask they don't see within 15 minutes is dropped. Only a phone or tablet can ask, and only phones and tablets with a recent Kinfold can be asked.

When someone has asked you, their history offers **Mute their asks for a day**. That works for anyone in the family, a guardian too, and they aren't told.

### SOS

**SOS** opens a screen with a button. Hold it for three seconds. Letting go earlier starts nothing. An SOS reaches the whole family at once, with the last place your phone knows. Where you are now follows as soon as your phone has found it. If it can't tell where it is, your family is told that too. On Android phones it sounds as an alarm, even on vibrate. On iPhones it is a time-sensitive notification, which most Focus modes let through. Your phone then shares exactly, every 15 seconds, until you end it, whatever you chose before.

The SOS screen also offers what works without your server: the phone's dialer with the emergency number filled in, and a text message with where you are. Kinfold never calls or texts anyone by itself.

**Emergency contacts**, on the SOS screen, are up to five people outside the family. **Text your emergency contacts where you are** opens your messaging app addressed to them. You send it. The list stays on your phone.

### Safe walk

**Safe walk**: choose how long you'll be (10 to 90 minutes), where you're going if it's one of your family's places, and a note. Your family is told. Until you tap **I'm there**, your phone shares exactly. If the time runs out, your phone asks you, and your family's phones say you're not there yet. **10 more minutes** or **30 more minutes** gives you longer and tells them.

### Drives and crash detection

Your phone notices when you drive. **Drives** lists your drives and those your family shares with you, each with its distance, top speed, hard braking and quick starts and, if the driver chose, how long the phone was used while moving. An adult chooses whether their drive reports go to the family. A teen's always go to their guardians, and the teen's phone says when it sends one. Mark a drive as one you rode in as a passenger, or delete it.

Crash detection is off unless you turn it on in **Drives**. After what looks like a crash, the phone asks **Did you crash?** If you don't answer within 30 seconds, it starts an SOS. Kinfold never calls emergency services. Crash detection hasn't been tested in a real car yet, so don't rely on it.

## Chat

**Chat** is the family's group chat, encrypted like everything else. Long-press a message to answer it. Links in messages are plain text, never opened or previewed. Your phone keeps the last 90 days.

## Share by link

**Share by link** makes a link for someone without Kinfold, such as a friend picking you up, lasting from an hour to a day. Send it from your phone's share sheet. Whoever opens it sees where you are, as precisely as your family does, until the link ends. Before you make one, the screen says what a link trusts: the page comes from your server, and its map tells the server roughly where you are. You can have five links open at a time. Each shows how often it was opened, and **End** ends it at once. If your server can't be reached at that moment, your phone stops updating the link all the same, and keeps asking the server to end it: until it has, people with the link may still see your last position.

## Teens and guardians

A teen joins with rules their guardians set, shown on the invite before they join. A teen's home screen says how they share now and until when. They can **Pause** or share **Approximate** only when their rules allow it, and can always share exactly.

**Ask your guardians** asks for a pause or approximate sharing, from now or later, for 15 minutes to a day, with a note. A guardian's phone shows the ask with **Allow** and **Decline**.

On a teen's row, a guardian has **Rules**: when the teen may pause or share approximately, how many days of history phones keep, how soon a quiet phone alerts the guardians, a weekly schedule, the pauses granted, and two alerts about driving, both off to begin with: when the teen's phone moves faster than a speed the guardian chooses, and when it is used in a moving car. The teen sees all of it in **Your rules**. A guardian's phone alerts them if a teen's phone pauses with nothing allowing it, or goes quiet for longer than the rules allow.

The teen settings end on the date the invite named. Once it has passed, the teen can end them in **Your rules**, and then shares as an adult does.

## Notifications and your lock screen

Kinfold's notifications never show more on a locked phone than it allows. Settings › **Hide names and places in notifications** makes every notification say only that something happened, on a watch or a car's display too, and keeps names off the home-screen widget.

**Alerts**, at the top of the home screen, keeps everything: check-ins, asks to check in, SOS, low batteries, and changes in how people share.

## Your data

Settings › **Your data**:

- **Save your data** writes everything Kinfold keeps on your phone into one file, where you choose: your family, places, the positions your phone keeps, drives, chat and settings.
- **Delete your account** leaves the family, deletes your account on the server and erases everything Kinfold kept on your phone. It can't be undone. A teen asks their guardians to remove them instead. The family's only admin first makes someone else an admin.

## Post-quantum encryption

Kinfold seals what your family shares so that even a future quantum computer couldn't open a recording of it, as long as the device that sends it and every device it's sent to can use it too. It's on by itself: a phone or tablet uses it once its system offers it (iOS 26 or later, Android 17, or Android 12 to 16 with a recent Google Play system update) and passes Kinfold's check of it, and so does the web map in Chrome or Edge 155 and later. Settings shows whether your phone uses it, and so does **This browser** on the web map. Your family's screen shows whether the family requires it.

Once every device in a family can use it, an admin's phone makes the family require it. After that, a device that can't use it is added only if an admin agrees, after a warning: the family then stops requiring it and everyone is told. From then on, what your family shares is only as strong as today's encryption, since it goes to that device too, and your family's settings and places from before can be read with its key. Positions and messages sent before stay protected.

If you aren't an admin and need to add such a device, such as an older tablet or the web map in Safari, ask an admin to tap Your family › **Let older devices in**. They see the same warning first, and everyone is told. For a day, and for as long as such a device stays in your family, anyone in the family can add one, and admins' phones don't make the family require post-quantum encryption again. If nobody added one, it is required again after the day. An admin can end the day sooner with **Require it again now**, once every device can use it.

## With a screen reader

Kinfold works with TalkBack and VoiceOver, and its text follows your phone's text size.

- **The map** is read as one item. Everyone on it is also in the list below it, with where they are and when, and so is each stay and move on a history.
- **SOS** is held for three seconds, as on screen: with TalkBack or VoiceOver on, double-tap and hold. The count is read out while you hold.
- **After a possible crash**, the countdown is read out every 10 seconds, then each of the last 5.
- **Sharing health** says in words what its coloured dots mean, so nothing depends on telling red from green.

## When something's wrong

- **A card says your phone can't reach your server.** It says why: no answer (check the phone's connection and any VPN), the server isn't serving, the server refused this phone, or the app is too old for the server.
- **Someone's position is old.** Their phone may be off, out of signal, or stopped by battery saving. Ask them to open **Sharing health**.
- **Your phone was off for days.** Once it's back, it gets the messages, check-ins, SOS and alerts of up to two weeks. Older ones are gone, and nobody is told. Where people were comes for the last day only, so the history has a gap before that.
- **An alert says someone's phone hasn't heard of a change to your family.** Someone joined or was removed more than a day ago, and that phone still goes by the family as it was. What it sends may still reach a person or a phone you removed. That phone can't notice this itself: your server may be keeping the change from it. Or it's an old message that waited while your phone was hardly connected. Meet in person, and check that you both see the same people and devices. If the alert keeps coming, tell whoever runs your server.
- **An alert says your server has an old version of your family.** The server's record of who is in your family has been older than your phone's for more than a day, for example after it was restored from a backup. Your phone keeps what it knows, but the server may refuse what it sends. Tell whoever runs your server: in repair mode, your phones put back what it lost.
- **The web map shows a red banner about your server.** It says what your server shows this browser of who is in your family that doesn't add up: a change that someone's phone knows of and the browser doesn't, a different history, an old one, or none at all. Do what the banner says. After you've checked with the person it names, **We've checked: hide this** takes that banner away. If it says the page couldn't catch up, the page tries again by itself.
- **You need help.** Settings › **Export the log** sends a log of which Kinfold runs on the phone and how sharing went: times, distances and connection states, never where you were, who you are or what you wrote. Send it to whoever helps you.

## What the server learns

The server can't read anything your family shares. It does see that your phone sends something, how big it is and when, and which accounts are in a family together. It can tell when one person's phone wakes another person's phone with a notification, as an ask to check in does, but not what the notification says. With a Home Assistant in the family, it can tell who lets it know when they're home, and since a phone tells Home Assistant right after it tells the family of an arrival or a departure at that place, it can tell which arrivals and departures those were. When it's asked for map tiles for a share link or the web map, it learns roughly where that map is looking. A search for an address sends your words to it. Settings › **Your server** shows which server your phone uses. Whoever runs that server can see the same, and no more.
