# College Engineering IDS Lab - Network Architecture Deep Dive

## Why This Document Exists

You are not confused because you are weak on networking.
You are confused because the word "router" is used in three different ways in real life:

1. Home box that does everything (router + switch + WiFi AP + DHCP + NAT).
2. Enterprise edge router/firewall (connects campus to internet).
3. Internal router or L3 core (moves traffic between VLANs/subnets).

Your mental model ("there are boxes where ethernet comes from and WiFi boxes") is correct for a real campus.
This guide maps that model directly to your current VM lab so you can decide the next design step with confidence.

---

## Short Answer First

1. No, this is not "switch or router". A real campus uses both.
2. In your current lab, libvirt networks behave like virtual switches.
3. Your router VM is currently a boundary router, not the mandatory path for all department-to-department traffic.
4. If you want all department traffic to pass the router, each department must be on a different subnet (and ideally VLAN).
5. You do not need a dedicated switch VM to achieve most realism goals.

---

## Real Campus Network in Plain Language

Think of a school network as roads:

1. Access switch = streets in one neighborhood.
2. Router/L3 core = highway interchange between neighborhoods.
3. Internet edge router/firewall = city gate to outside world.
4. WiFi AP = wireless entrance to the nearest neighborhood street.

### Physical boxes you usually see

1. Patch panel: cable termination and organization.
2. Access switch: where many ethernet cables from offices/classrooms terminate.
3. Core/distribution switch (often L3-capable): aggregates buildings/floors and can route VLANs.
4. Edge firewall/router: internet boundary.
5. WiFi APs: connected into switch ports.

So the "box where ethernet comes from" is very often a switch, not necessarily a router.

---

## The One Rule That Explains Most Confusion

A host decides whether to use a router by subnet math.

If source and destination are in the same subnet, it sends directly at layer 2 (switch path).
If destination is in a different subnet, it sends to default gateway (router path).

That is why same-subnet departments can talk without passing your router VM.

---

## How Your Current Lab Is Built

### Current networks

1. attacker-net: 10.50.0.0/29
2. campus-backbone: 10.60.0.0/24
3. mgmt-net: 10.70.0.0/28

Relevant files:

1. [provisioning/networks/attacker-net.xml](provisioning/networks/attacker-net.xml)
2. [provisioning/networks/campus-backbone.xml](provisioning/networks/campus-backbone.xml)
3. [provisioning/networks/mgmt-net.xml](provisioning/networks/mgmt-net.xml)

### Important detail

Each libvirt network has its own .1 gateway/NAT.
So there is already an upstream virtual router function on each network.

### Router VM role in this design

Router VM has NICs on attacker-net, campus-backbone, and mgmt-net:

1. [provisioning/domains/router-vm.xml](provisioning/domains/router-vm.xml)

Router forwarding rules are applied during bootstrap:

1. [provisioning/scripts/bootstrap_vm.sh](provisioning/scripts/bootstrap_vm.sh)

### Why only one department appears active sometimes

Usually because only one department is generating traffic at that moment.
Dashboard reflects what is generated plus what IDS monitors are writing.

---

## Are We Missing a Switch VM?

### Should you add one now?

Short answer: usually no.

Reason:

1. libvirt network bridge already acts as a virtual switch domain.
2. Adding a separate switch VM gives visual realism, but not much functional gain for IDS results at this stage.
3. Biggest realism gain comes from subnet/VLAN segmentation, not from adding a switch VM icon.

### When a switch VM is useful

1. You want to teach explicit L2 behavior and STP trunk/access concepts.
2. You want packet capture on a dedicated virtual L2 middlebox.
3. You want to demonstrate managed switch features in a thesis demo.

---

## Can Your Host Handle a More Realistic Topology?

Based on your topology data:

1. Host: 8 threads, 23 GiB RAM.
2. Existing full topology: 11 VMs, roughly 9.5 GiB assigned RAM.
3. 54 containers add overhead but still manageable for short runs.

### Resource impact of each realism option

1. Option A (no new VM, route policy only): minimal extra load.
2. Option B (department subnet segmentation, no switch VM): minimal to moderate extra ops complexity, very small runtime overhead.
3. Option C (add switch VM): +256 to 1024 MiB RAM, extra CPU and operational complexity.
4. Option D (full VLAN trunk model): biggest complexity, still feasible on your host if runs are controlled.

Conclusion: your computer can likely handle Option B comfortably and Option C for demos.

---

## What "Different Subnet" and "VLAN" Mean

### Subnet

A subnet is an IP boundary.

Example:

1. Dept Computer: 10.60.13.0/29
2. Dept Electrical: 10.60.12.0/29

Now they are different IP neighborhoods.
Traffic between them must hit a router.

### VLAN

A VLAN is a layer 2 isolation tag on switch infrastructure.

You can think of VLAN as separate virtual switches on the same physical switch hardware.

VLANs are usually paired with subnets:

1. VLAN 13 -> 10.60.13.0/29
2. VLAN 12 -> 10.60.12.0/29

Different VLANs usually require routing between them.

### In your VM lab

You can get 80 to 90 percent of the realism by subnet separation alone.
You can add explicit VLAN tagging later if needed for advanced demonstration.

---

## Why an Attacker Still Works Even If Router Is Not in Every Path

Attackers come in multiple positions:

1. External attacker (internet side): traffic must cross edge router/firewall.
2. Internal attacker in same subnet: can attack peers directly through switching.
3. Internal attacker in another subnet: must cross a router.

So both attack styles are real.
Your current attacker-net to campus design is modeling case 1 or case 3, which is valid.

---

## Realism Paths You Can Choose

## Path 1 - Keep Current Topology, Improve Traffic Pattern (Fastest)

Use today if you need results quickly.

What you do:

1. Keep current networks unchanged.
2. Run benign generators from multiple department VMs.
3. Keep attacker idle during baseline.
4. Inject attacks later from attacker-vm.

What improves:

1. Better dashboard activity diversity.
2. Better experimental narrative (baseline -> attack -> recovery).

What does not improve:

1. Inter-department traffic still may bypass router-vm.

---

## Path 2 - Department Subnet Segmentation Without Switch VM (Best Next Step)

Recommended as your next major upgrade.

What you do:

1. Create one virtual network per department subnet.
2. Connect each department VM only to its own subnet network.
3. Connect router-vm to all department subnet networks.
4. Set department default gateway to router interface in each subnet.

What improves:

1. All inter-department traffic must route through router-vm.
2. Router activity becomes meaningful and visible.
3. Architecture better matches campus segmentation logic.

What gets harder:

1. Router VM needs many NICs and clear interface naming.
2. More network XML files and DHCP reservations.
3. More route and iptables management.

---

## Path 3 - Add Switch VM Plus Segmented Subnets (High Fidelity Demo)

Use if thesis defense needs explicit switch visualization.

What you do:

1. Add one switch VM (Linux bridge or Open vSwitch or RouterOS-like image).
2. Attach department links through switch VM.
3. Keep router-vm as L3 boundary.

What improves:

1. Great visual explanation of access layer versus routing layer.
2. Strong pedagogical value.

What gets harder:

1. Extra VM overhead and troubleshooting.
2. Larger failure surface during demo.

---

## Path 4 - Full VLAN Trunk Model (Most Real, Most Complex)

Use only if you want advanced network engineering objectives.

What you do:

1. Create trunk links and VLAN subinterfaces.
2. Map each department to VLAN ID plus subnet.
3. Route at router-vm or L3 core equivalent.

What improves:

1. Highest realism.

What gets harder:

1. Significantly more complexity than needed for many IDS projects.

---

## Concrete Recommendation For Your Project

### Recommended near-term path

1. Immediately run multi-department baseline traffic (Path 1).
2. Stabilize IDS monitor across all active department VMs.
3. After stable data collection, implement Path 2 (department subnet segmentation).
4. Treat switch VM as optional visual enhancement, not mandatory foundation.

This gives the best ratio of realism to complexity.

---

## Implementation Blueprint For Path 2

This is the practical plan you can execute in stages.

### Stage 0 - Freeze a known-good baseline

1. Confirm current daily-build works end to end.
2. Save working configs and sample run logs.
3. Do not change everything at once.

### Stage 1 - Define segmented department networks

Create network XMLs such as:

1. dept-computer-net with CIDR 10.60.13.0/29
2. dept-electrical-net with CIDR 10.60.12.0/29
3. dept-mechanical-net with CIDR 10.60.18.0/29

Start with only 3 departments in daily mode, not all 9.

### Stage 2 - Attach NICs

1. Router-vm gets one NIC per department network plus attacker-net plus mgmt-net.
2. Each department VM gets exactly one department subnet NIC plus mgmt-net.

### Stage 3 - Gateway and forwarding

1. Department default route should point to router IP in that subnet.
2. Router enables IP forwarding.
3. Router applies NAT and forward policies where needed.

### Stage 4 - Validate with simple tests

1. Dept A can reach Dept B only through router (check traceroute route hop).
2. Attacker reaches departments through router.
3. Router monitor sees transit spikes during attacks.

### Stage 5 - Scale to full topology

1. Expand from 3 departments to all 9.
2. Keep mgmt-net unchanged for operational SSH stability.

---

## Dashboard Expectations After Segmentation

What should become more obvious:

1. Router node sees more meaningful transit-related IDS events.
2. Department traffic appears more distributed if generators run in multiple VMs.
3. Attack injection from attacker-vm should create visible risk shifts across router and target departments.

What still depends on workload:

1. No traffic generation means no event updates.
2. If only one department generates traffic, that department still dominates charts.

---

## Common Pitfalls To Avoid

1. Running traffic generator with broken multiline shell syntax.
2. IDS monitor missing Python dependencies in Alpine.
3. Model files copied to models directory while service looks in scripts directory.
4. Assuming collector running means traffic is running.
5. Changing topology and traffic scripts simultaneously without staged validation.

---

## Practical Decision Tree

If your immediate goal is report evidence this week:

1. Stay on current topology.
2. Run traffic from multiple departments.
3. Run attacker phase.
4. Export dashboard evidence.

If your goal is architecture realism for final defense:

1. Move to Path 2 segmented subnets.
2. Demonstrate that inter-department flow must traverse router.
3. Optionally add switch VM only if examiner expects explicit L2 box modeling.

---

## What To Do Next (Recommended Sequence)

1. Stabilize monitor and logging for 3 daily-build departments.
2. Run 10-minute benign baseline from all 3 departments.
3. Inject one attack from attacker-vm while baseline continues.
4. Capture dashboard evidence and evaluate.
5. Then branch into segmented-network implementation.

---

## Final Clarification

You are not misunderstanding networking.
Your current lab is a simplified architecture where virtual switch behavior is implicit.
That simplification is what makes router behavior look less central than you expected.

Your next upgrade is not "replace router with switch".
Your next upgrade is "add proper segmentation so router becomes mandatory transit".
