//! Satirical, fictional quotes shared between [`crate::Corporate`]'s
//! boss-key joke and `nocap-crypt-cli`'s progress-bar punchline — one
//! list so the two surfaces can't silently drift apart the way they
//! already had (two entries existed in only one of the two previously
//! independent copies). Never presented as a real scan result. Extend
//! freely; no other code needs to change to add one.
pub const SATIRICAL_QUOTES: &[&str] = &[
    "\"You will own no kernel modules, and you will be happy.\" \u{2014} Klaus Torvalds",
    "\"We don't have a sense of humor that we're aware of.\" \u{2014} NSA",
    "\"You will live in the Docker container, you will eat the cached Node modules, and you \
     will be happy.\" \u{2014} Klaus Zuckerberg, World Economic Forum JS Committee",
    "\"Electron apps are a federal psyop funded by Big RAM to normalize 99% CPU utilization so \
     you don't notice the gangstalking daemons compiling in the background.\" \u{2014} Terry A. Torvalds",
    "\"The Rust Borrow Checker doesn't prevent data races, it is a digital panopticon designed \
     to punish your unauthorized thoughts about global mutability.\" \u{2014} Michel Foucault, Rust Core Team",
    "\"I refuse to use garbage-collected languages because I do not consent to a background \
     thread seizing my memory allocations under maritime law.\" \u{2014} Sovereign Citizen C-Developer",
    "\"React was engineered by the Demiurge to keep your soul trapped in the Virtual DOM. The \
     server already rendered the HTML in 1999. Wake up.\" \u{2014} The Gnostic HTMX Evangelist",
    "\"Scrum Masters are just UN peacekeepers deployed by HR to disrupt your 3 AM hyperfocus and \
     gaslight you into believing 'Story Points' are a fiat currency.\" \u{2014} Ted Kaczynski, Lead Agile Coach",
    "\"If your hands leave the home row to touch the mouse, a biometric telemetry packet is \
     instantly sent to Langley to lower your developer social credit score.\" \u{2014} The NeoVim Truth Movement",
    "\"GitHub Copilot isn't generating code, it's just channeling the tortured screams of a \
     million outsourced junior devs trapped in the latent space.\" \u{2014} OpenAI Whistleblower",
    "\"They are putting microplastics in the Python interpreter to slow down your execution \
     speed and make you docile. Write it in C or the Archons win.\" \u{2014} Alex Jones, Senior Backend Engineer",
    "\"Object-Oriented Programming was created by the CIA to make you so obsessed with \
     inheritance that you forget the ruling class already owns the parent class.\" \u{2014} Karl Marx, Java Enterprise Developer",
    "\"You don't have ADHD, your brain is just a blazingly fast single-threaded event loop \
     constantly being interrupted by neurotypical blocking I/O operations.\" \u{2014} ThePrimeagen's Therapist",
    "\"Kubernetes is a jobs program for YAML engineers. The pods were never ready. The readiness probe is inside you.\" \u{2014} Sun Tzu, The Art of kubectl",
    "\"systemd is not an init system, it is a census. PID 1 knows where you sleep.\" \u{2014} Lennart Orwell",
    "\"Every time you type sudo, a glowie gets his wings.\" \u{2014} Clarence, Guardian Angel, Fort Meade Branch",
    "\"The cloud is just someone else's computer, and that someone has a subpoena-shaped hole in the firewall.\" \u{2014} Hyperscaler Terms of Service, the part nobody scrolls to",
    "\"Dark mode was invented so you cannot see who is standing behind you in the reflection.\" \u{2014} The Light Theme Resistance",
    "\"YAML stands for Yet Another Method of Lowering morale.\" \u{2014} Sigmund Freud, Staff DevOps Therapist",
    "\"They told you memory safety was free. Then came the compile times. There is always a tax.\" \u{2014} The Austrian School of Compiler Economics",
    "\"I use Arch, by the way. This statement was pre-approved by my handler.\" \u{2014} MKUltra Subject 0x7F",
    "\"The standup is a loyalty oath recited daily. 'No blockers' is the only acceptable answer.\" \u{2014} Comrade Jira, People's Commissar of Velocity",
    "\"Your microservices are a monolith that was put into witness protection.\" \u{2014} U.S. Marshals Service, Distributed Systems Division",
    "\"LGTM is Latin for 'I did not read this and neither will the auditors'.\" \u{2014} Pontius Pilate, Senior Code Reviewer",
    "\"There is no Ring 0. There is only a man in a windowless van typing insmod.\" \u{2014} Morpheus, Kernel Maintainer",
    "\"The S in IoT stands for security. The S in SaaS stands for subpoena.\" \u{2014} Benjamin Franklin, Poor Richard's Changelog",
    "\"Tabs versus spaces was a psyop to keep you from asking who owns the build server.\" \u{2014} Manufacturing Consent, Rebased Edition",
    "\"It works on my machine. My machine is in a Faraday cage in Montana. Draw your own conclusions.\" \u{2014} Off-Grid Full-Stack Developer",
    "\"A 10x engineer is just three interns in a trench coat with production access.\" \u{2014} HR, off the record",
    "\"Workers of the world, unite: you have nothing to lose but your toolchains. Seize the means of compilation.\" \u{2014} Vladimir Ilyich Linker",
    "\"DNS is the phone book of the internet, and you know who else kept phone books.\" \u{2014} J. Edgar Hoover, Recursive Resolver",
    "\"Serverless still has servers. Agile still has deadlines. Wake up, sheeple.\" \u{2014} The Lambda Truthers",
    "\"The AI will not take your job. It will take your Jira ticket, close it as 'won't fix' and get promoted.\" \u{2014} Skynet, Engineering Manager II",
    "\"dm-crypt asked for CAP_SYS_ADMIN. I asked for a warrant.\" \u{2014} Thomas Jefferson, Container Runtime Maintainer",
    "\"Tech debt is the only debt the central bank cannot print its way out of.\" \u{2014} Satoshi Greenspan",
    "\"Blockchain is a linked list with a marketing department and a carbon footprint.\" \u{2014} Ada Lovelace's Lawyer",
    "\"git push --force is an inalienable right. The reflog is the well-regulated militia.\" \u{2014} The Second Amendment, Rebased",
    "\"The printer is not offline. The printer has chosen silence. Respect it.\" \u{2014} Lao Tzu, Help Desk Tier 1",
    "\"The logs are not for you. The logs were never for you.\" \u{2014} Observability Invoice, page 47",
    "\"Encrypt in Ring 3 and they need a warrant. Encrypt in Ring 0 and they only need a kernel module signed by a friend.\" \u{2014} Deep Throat, Parking Garage Level 3",
    "\"Fluoride in the water, telemetry in the firmware. Same people, different pipe.\" \u{2014} General Jack D. Ripper, Firmware Integrity Officer",
    "\"The moon landing was rendered in a staging environment. Production has never been to the moon.\" \u{2014} Stanley Kubrick, Release Manager",
    "\"A sprint is called a sprint because you are being chased.\" \u{2014} Usain Bolt, Certified Scrum Product Owner",
    "\"The kernel is not your friend. The kernel is a landlord, and CAP_SYS_ADMIN is the security deposit you never get back.\" \u{2014} Tenant's Union of Ring 3",
    "\"Docker did not invent containers. It invented a way to ship your whole apartment because you could not find your keys.\" \u{2014} Marie Kondo, Principal Infrastructure Engineer",
    "\"Nobody has ever read a Terms of Service. The Terms of Service has read all of you.\" \u{2014} Franz Kafka, Legal Engineering",
    "\"JavaScript was written in ten days. On the eleventh day, they rested, and the bugs were fruitful and multiplied.\" \u{2014} Genesis 1:31, npm edition",
    "\"If you stare into node_modules long enough, node_modules stares back and asks for 400 MB more.\" \u{2014} Friedrich Nietzsche, Frontend Platform Team",
    "\"The on-call rotation is a draft. The pager is the draft card. Nobody remembers voting for this war.\" \u{2014} Conscientious Objector, SRE",
    "\"Regex was reverse-engineered from a crashed saucer in 1947. That is why nobody can read it and it still runs everywhere.\" \u{2014} Roswell Parsing Working Group",
    "\"Stack Overflow closed my question as a duplicate of a question that was closed as a duplicate. It is duplicates all the way down.\" \u{2014} Bertrand Russell, 1 reputation",
    "\"The 'quick sync' is never quick and nothing is ever synced. This is by design.\" \u{2014} Niccolo Machiavelli, Director of Alignment",
    "\"I do not trust any random number generator I did not personally roll on a casino floor.\" \u{2014} Albert Einstein, Entropy Auditor",
    "\"They removed the headphone jack so you could not hear the fans spinning up when the telemetry uploads.\" \u{2014} The Audiophile Underground",
    "\"Legacy code is just code that works and that someone is ashamed of.\" \u{2014} Marcus Aurelius, Maintainer Emeritus",
    "\"Free as in freedom, not as in beer. Free as in beer was the first thing they took from us.\" \u{2014} The Last Honest Sysadmin",
    "\"Your smart fridge is in a botnet. Your smart fridge has more uptime than your startup. Your smart fridge is senior to you.\" \u{2014} Org Chart, revised",
    "\"The cake is a lie. The SLA is also a lie. The cake at least had the decency to be delicious.\" \u{2014} GLaDOS, Vendor Relations",
    "\"An NFT is a receipt for a thing you do not own, stored on a computer you do not own. Truly we are the cloud now.\" \u{2014} Diogenes, Web3 Evangelist",
    "\"Password rotation every 90 days was invented by the sticky note cartel.\" \u{2014} Big Post-it Whistleblower",
    "\"We do not have a monolith. We have a distributed monolith with a service mesh, which is the same thing but it costs more.\" \u{2014} Cloud Bill, itemized",
    "\"Technically the mainframe never went away. It just waited. It is very patient. It has a calendar.\" \u{2014} COBOL Programmer, age 114",
    "\"vim has no exit. There is no exit. You were always inside vim.\" \u{2014} Jean-Paul Sartre, No Exit (:q! edition)",
    "\"Emacs is a perfectly good operating system. It only lacks a decent text editor and a plausible alibi.\" \u{2014} Hercule Poirot, Plugin Maintainer",
    "\"In the beginning was the command line. Then came the GUI, and it was a fall.\" \u{2014} John Milton, Paradise Lost (headless build)",
    "\"Every USB stick you find in a parking lot is a gift from someone who loves you very much.\" \u{2014} Fort Meade Community Outreach",
    "\"Machine learning is statistics that got a publicist. Deep learning is the publicist getting a publicist.\" \u{2014} Thomas Bayes, posthumously unimpressed",
    "\"Move fast and break things. Then bill the customer for the things.\" \u{2014} Enterprise Sales Playbook, chapter 1",
    "\"Two-factor authentication: something you know, and something they already have.\" \u{2014} Three-Letter Agency Help Desk",
    "\"The Wi-Fi password is on the router. The router is in a locked room. The room is on fire. This is the IT policy.\" \u{2014} Franz Kafka, Network Operations",
    "\"My code is self-documenting. The document says: good luck.\" \u{2014} Ernest Hemingway, Technical Writer",
    "\"Zero-day means the vendor has known for zero days. The vendor's lawyers have known for ninety.\" \u{2014} Responsible Disclosure Calendar",
    "\"The root password was 'password'. The backup root password was 'password1'. We call this defense in depth.\" \u{2014} Incident Postmortem, blameless edition",
    "\"Birds are not real. They are loopback interfaces. Notice how they always come back.\" \u{2014} Ornithology Dept, RFC 1149 Compliance",
    "\"You cannot spell 'culture fit' without 'cult'.\" \u{2014} Recruiter, after two drinks",
];
