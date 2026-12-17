# wolfIP Intel E610 port

Polled driver for the Intel Ethernet Controller E610 (ixgbe family, PCIe), for a bootloader or bare-metal stage that needs a small network path, for example a TFTP fetch from a peer. One RX ring and one TX ring with advanced descriptors, no interrupts, no offloads.

## Model

- The board selects the PCI function (bus/device/function) and passes PCI config access, a microsecond delay, and optional CPU-to-bus (`virt_to_dma`) and BAR-to-CPU (`map_bar`, given the bus address and the `E610_BAR0_MAP_SIZE` bytes the driver uses) address translations through `struct intel_e610_ops`. Both default to identity mapping. The driver has no bootloader or OS types in its interface.
- PCI enumeration (BAR0 assignment) is done before the driver runs. The driver checks the vendor/device ID and that BAR0 is an assigned memory BAR, enables memory decode with bus mastering off, resets the function, and only then enables bus mastering to set up the rings.
- The PHY and the link belong to the E610 firmware. The driver talks to it through the Admin Command Interface (ACI): Get Version first (API major 1 required), and Setup Link (enable + restart) only when the link is down after reset. A working link is never reconfigured.
- Firmware in recovery or debug mode is refused; rollback mode is accepted with a log message.
- All state, the descriptor rings and the packet buffers live in `struct intel_e610_dev`, which the caller provides. Two functions (two ports) need two instances. Use `INTEL_E610_DMA_ATTR` to place the instance in a known memory region.
- DMA is assumed cache coherent and the host little endian (x86). One 2 KB buffer per descriptor; a frame that spans descriptors is dropped whole.

## API

- `intel_e610_init(dev, ops, ll)`: bring up one function and fill the wolfIP `ll_dev`. Does not wait for link.
- `intel_e610_link_speed(dev)`: Mb/s, 0 while down.
- `intel_e610_stop(dev)`: disable RX and TX, reset the function, clear driver-load and PCI bus mastering, zero the descriptor rings. Call it on every exit path and before handing control to another program. It returns 0 only when the queues stopped, the reset completed and Bus Master reads back clear; on any other result do not hand the DMA memory to another program. A failure stays reported until the next init.
- `intel_e610_stack_init(&s, dev, ops, ip, mask, gw, link_timeout_ms)`: one call that returns a ready wolfIP stack with a static IPv4 address, or stops the device and returns an error. It waits up to `link_timeout_ms` for the link; 0 returns at once with the link still coming up, for a caller that polls `intel_e610_link_speed()` later.

## Files

- `intel_e610.h`: register map, descriptors, ops and device structs, API.
- `intel_e610.c`: driver.
- `config.h`: wolfIP configuration for this port: static IPv4, DHCP off, small socket counts.
- `test_intel_e610.c`: host unit test against a register model (`make build/test-intel-e610`).

A host build links `intel_e610.c` directly, without this Makefile, with only `-Isrc/port/intel_e610 -Isrc -I.` (port directory first, so its `config.h` is used) and freestanding flags, for example the wolfBoot x86 stage-2 set `-m64 -ffreestanding -nostdlib -fno-PIC -mno-sse -Os`. CI builds it that way.

## Supported devices

0x57AE, 0x57AF, 0x57B0, 0x57B1 (E610-AT2, 1000BASE-T) and 0x57B2. Only 0x57B1 has been seen on hardware so far (PCI enumeration only, the data path is not yet tested on silicon).

## Reference

Intel Ethernet Controller E610 Datasheet, Rev 1.0: reset and initialization (4.6), bus lead disable (5.2.4.3.2), advanced descriptors (7.1.5.2, 7.2.3.2.4), ACI (10.11.2), firmware modes (GL_MNG_FWSM, 14.3).
