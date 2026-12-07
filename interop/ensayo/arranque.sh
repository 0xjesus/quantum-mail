#!/bin/sh
# Con cgroupns privado, la vista de cgroup del contenedor es solo su propio subárbol; se monta escribible para
# que systemd cree ahí sus grupos. No afecta los cgroups del resto de la máquina.
mount -o remount,rw /sys/fs/cgroup 2>/dev/null || true
exec /sbin/init
