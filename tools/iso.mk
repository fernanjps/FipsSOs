# Live and disposable-disk QA media share the exact same kernel and initramfs.
iso: build initramfs $(DISK_IMAGE) $(LIMINE_DIR)/.ready
	rm -rf $(ISO_ROOT)
	mkdir -p $(ISO_ROOT)/boot/limine
	mkdir -p $(ISO_ROOT)/EFI/BOOT
	cp -v $(KERNEL_ELF) $(ISO_ROOT)/boot/fipsos-kernel
	cp -v $(INITRAMFS_TAR) $(ISO_ROOT)/boot/initramfs.tar
	cp -v limine.conf $(ISO_ROOT)/boot/limine/
	cp -v $(LIMINE_DIR)/limine-bios.sys $(ISO_ROOT)/boot/limine/
	cp -v $(LIMINE_DIR)/limine-bios-cd.bin $(ISO_ROOT)/boot/limine/
	cp -v $(LIMINE_DIR)/limine-uefi-cd.bin $(ISO_ROOT)/boot/limine/
	cp -v $(LIMINE_DIR)/BOOTX64.EFI $(ISO_ROOT)/EFI/BOOT/
	$(call pack_iso,$(ISO_IMAGE),$(ISO_ROOT))

define pack_iso
	xorriso -as mkisofs -b boot/limine/limine-bios-cd.bin \
		-no-emul-boot -boot-load-size 4 -boot-info-table \
		--efi-boot boot/limine/limine-uefi-cd.bin \
		-efi-boot-part --efi-boot-image --protective-msdos-label \
		$(2) -o $(1)
	$(LIMINE_DIR)/limine bios-install $(1)
endef

QA_RW_ISO ?= $(BUILD_DIR)/v106_qa_rw.iso

# Separate artifact for disposable QEMU disks. Never modify the Live tree.
.PHONY: qa-rw-iso
qa-rw-iso: iso
	sed '0,/kernel_path:/s|kernel_path:|cmdline: fipsos.rw_internal=1\n    kernel_path:|' limine.conf > $(BUILD_DIR)/v106_rw.conf
	$(call pack_iso,$(QA_RW_ISO),-graft-points $(ISO_ROOT) /boot/limine/limine.conf=$(BUILD_DIR)/v106_rw.conf)

# QEMU usb-net offers RNDIS first. Exercise its second configuration on a Live copy.
.PHONY: qa-ecm-iso
qa-ecm-iso: iso
	sed '0,/kernel_path:/s|kernel_path:|cmdline: fipsos.usb_net=ecm\n    kernel_path:|' limine.conf > $(BUILD_DIR)/v1071_ecm.conf
	$(call pack_iso,$(BUILD_DIR)/v1071_ecm.iso,-graft-points $(ISO_ROOT) /boot/limine/limine.conf=$(BUILD_DIR)/v1071_ecm.conf)
