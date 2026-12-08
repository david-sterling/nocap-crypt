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
];
