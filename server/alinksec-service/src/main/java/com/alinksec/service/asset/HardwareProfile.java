package com.alinksec.service.asset;

import com.alinksec.common.util.JsonUtils;
import com.alinksec.proto.HostHardware;
import org.bouncycastle.util.IPAddress;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

/** Copy only bounded profile fields. An invalid extension must not block other asset categories. */
final class HardwareProfile {
    private static final Pattern MAC = Pattern.compile("[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){0,31}");
    private static final Pattern ADDRESS = Pattern.compile("[0-9a-fA-F:.]{2,45}/[0-9]{1,3}");

    private static boolean text(String value, int limit) {
        return value.length() <= limit && value.chars().noneMatch(Character::isISOControl);
    }

    static String encode(HostHardware hardware, long receivedAt) {
        if (hardware.getSerializedSize() > 48 * 1024 || hardware.getInterfacesCount() > 32
                || !text(hardware.getCpuModel(), 256) || !text(hardware.getVirtualization(), 64)
                || !text(hardware.getVirtualizationRole(), 32) || hardware.getCollectedAt() <= 0 || hardware.getCollectedAt() > 253402300799999L
                || hardware.getPhysicalCores() < 0 || hardware.getPhysicalCores() > hardware.getLogicalCpus()
                || hardware.getLogicalCpus() > 1_000_000 || hardware.getMemoryBytes() < 0
                || hardware.getSwapBytes() < 0) return null;
        var names = new HashSet<String>();
        var links = new ArrayList<Map<String, Object>>();
        for (var link : hardware.getInterfacesList()) {
            if (!text(link.getName(), 128) || link.getName().isBlank() || !names.add(link.getName())
                    || !link.getMac().isEmpty() && !MAC.matcher(link.getMac()).matches()
                    || link.getMtu() < 0 || link.getAddressesCount() > 16) return null;
            for (String cidr : link.getAddressesList()) {
                if (cidr.length() > 49 || !ADDRESS.matcher(cidr).matches()
                        || !IPAddress.isValidWithNetMask(cidr)) return null;
            }
            links.add(Map.of("name", link.getName(), "mac", link.getMac(), "mtu", link.getMtu(),
                    "up", link.getUp(), "addresses", link.getAddressesList()));
        }
        var data = new LinkedHashMap<String, Object>();
        data.put("collectedAt", hardware.getCollectedAt());
        data.put("receivedAt", receivedAt);
        data.put("partial", hardware.getPartial());
        data.put("cpuModel", hardware.getCpuModel());
        data.put("physicalCores", hardware.getPhysicalCores());
        data.put("logicalCpus", hardware.getLogicalCpus());
        data.put("memoryBytes", hardware.getMemoryBytes());
        if (hardware.hasSwapBytes()) data.put("swapBytes", hardware.getSwapBytes());
        data.put("virtualization", hardware.getVirtualization());
        data.put("virtualizationRole", hardware.getVirtualizationRole());
        data.put("interfaces", links);
        return JsonUtils.write(data);
    }
}
