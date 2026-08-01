<script setup lang="ts">
  import { Icon } from "@iconify/vue";
  import type { VerificationResult } from "#shared/types";

  const props = withDefaults(
    defineProps<{
      result: VerificationResult;
      /** Hide the "Verify Another QR" action when embedded in a standalone result page. */
      showActions?: boolean;
    }>(),
    {
      showActions: true,
    },
  );

  const emit = defineEmits<{
    reset: [];
  }>();

  const hasSignerProfile = computed(() => {
    const profile = props.result.signer_profile;
    return !!(
      profile?.name ||
      profile?.role ||
      profile?.organization ||
      profile?.email
    );
  });

  // Map verification status to display icon, label, and color classes.
  const statusConfig = computed(() => {
    switch (props.result.status) {
      case "authentic":
        return {
          icon: "lucide:check-circle-2",
          label: "VERIFIED",
          color: "emerald",
          bg: "bg-emerald-50",
          border: "border-emerald-200",
          text: "text-emerald-700",
          iconColor: "text-emerald-500",
        };
      case "cloned":
        return {
          icon: "lucide:copy-x",
          label: "CLONED QR DETECTED",
          color: "orange",
          bg: "bg-orange-50",
          border: "border-orange-300",
          text: "text-orange-700",
          iconColor: "text-orange-500",
        };
      case "tampered":
        return {
          icon: "lucide:x-circle",
          label: "INVALID",
          color: "red",
          bg: "bg-red-50",
          border: "border-red-200",
          text: "text-red-700",
          iconColor: "text-red-500",
        };
      case "not_yet_valid":
        return {
          icon: "lucide:clock",
          label: "EARLY ACCESS DENIED",
          color: "amber",
          bg: "bg-amber-50",
          border: "border-amber-200",
          text: "text-amber-700",
          iconColor: "text-amber-500",
        };
      case "expired":
        return {
          icon: "lucide:alert-triangle",
          label: "ACCESS REJECTED",
          color: "gray",
          bg: "bg-gray-50",
          border: "border-gray-200",
          text: "text-gray-700",
          iconColor: "text-gray-500",
        };
      case "replay_blocked":
        return {
          icon: "lucide:shield-off",
          label: "REPLAY BLOCKED",
          color: "red",
          bg: "bg-red-50",
          border: "border-red-200",
          text: "text-red-700",
          iconColor: "text-red-500",
        };
      default:
        return {
          icon: "lucide:alert-circle",
          label: "ERROR",
          color: "red",
          bg: "bg-red-50",
          border: "border-red-200",
          text: "text-red-700",
          iconColor: "text-red-500",
        };
    }
  });

  /** Format verification timestamps for detail rows. */
  function formatDate(d?: string) {
    if (!d) return "-";
    try {
      return new Date(d).toLocaleString("en-US", {
        dateStyle: "long",
        timeStyle: "short",
      });
    } catch {
      return d;
    }
  }

  /** Format document byte size for detail rows. */
  function formatSize(bytes?: number) {
    if (!bytes) return "-";
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1048576) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / 1048576).toFixed(2)} MB`;
  }
</script>

<template>
  <div class="space-y-4">
    <!-- Status card -->
    <div
      :class="[statusConfig.bg, statusConfig.border]"
      class="rounded-2xl border p-8 text-center"
    >
      <Icon
        :icon="statusConfig.icon"
        :class="statusConfig.iconColor"
        class="w-14 h-14 mx-auto mb-3"
      />
      <h3 :class="statusConfig.text" class="text-xl font-bold tracking-tight">
        {{ statusConfig.label }}
      </h3>
      <p class="text-sm mt-1.5" :class="statusConfig.text">
        {{ result.message }}
      </p>
    </div>

    <!-- QR Cloning Detection Warning -->
    <div
      v-if="result.cloning_suspected"
      class="p-3.5 bg-orange-50 border border-orange-300 rounded-xl text-sm text-orange-800 font-medium"
    >
      <Icon icon="lucide:copy-check" class="inline w-4 h-4 mr-1" />
      Clone risk {{ result.clone_risk_level || "medium" }}, score
      {{ result.clone_risk_score ?? 0 }}/100 from
      {{ result.unique_source_count }} unique sources.
    </div>

    <!-- High scan count warning (non-cloning) -->
    <div
      v-else-if="result.scan_count && result.scan_count > 5"
      class="p-3.5 bg-amber-50 border border-amber-200 rounded-xl text-sm text-amber-700 font-medium"
    >
      <Icon icon="lucide:alert-triangle" class="inline w-4 h-4 mr-1" />
      This QR has been scanned {{ result.scan_count }} times.
    </div>

    <!-- Signer profile -->
    <div
      v-if="hasSignerProfile"
      class="bg-white rounded-2xl border border-gray-200/80 p-5 text-sm space-y-2.5"
    >
      <h4 class="font-bold text-gray-900 mb-3">Signer Details</h4>
      <div
        v-if="result.signer_profile?.name"
        class="flex justify-between gap-4"
      >
        <span class="text-gray-500">Name</span>
        <span class="text-gray-700 font-medium text-right">{{
          result.signer_profile.name
        }}</span>
      </div>
      <div
        v-if="result.signer_profile?.role"
        class="flex justify-between gap-4"
      >
        <span class="text-gray-500">Position / Role</span>
        <span class="text-gray-700 text-right">{{
          result.signer_profile.role
        }}</span>
      </div>
      <div
        v-if="result.signer_profile?.organization"
        class="flex justify-between gap-4"
      >
        <span class="text-gray-500">Institution / Company</span>
        <span class="text-gray-700 text-right">{{
          result.signer_profile.organization
        }}</span>
      </div>
      <div
        v-if="result.signer_profile?.email"
        class="flex justify-between gap-4"
      >
        <span class="text-gray-500">Email</span>
        <a
          :href="`mailto:${result.signer_profile.email}`"
          class="text-emerald-700 hover:text-emerald-800 text-right break-all"
        >
          {{ result.signer_profile.email }}
        </a>
      </div>
    </div>

    <!-- Detail info (for authentic, cloned, not_yet_valid, expired) -->
    <div
      v-if="
        ['authentic', 'cloned', 'not_yet_valid', 'expired'].includes(
          result.status,
        ) && result.file_name
      "
      class="bg-white rounded-2xl border border-gray-200/80 p-5 text-sm space-y-2.5"
    >
      <h4 class="font-bold text-gray-900 mb-3">Document Details</h4>
      <div class="flex justify-between">
        <span class="text-gray-500">File Name</span
        ><span class="text-gray-700 font-medium">{{ result.file_name }}</span>
      </div>
      <div class="flex justify-between">
        <span class="text-gray-500">Size</span
        ><span class="text-gray-700">{{ formatSize(result.file_size) }}</span>
      </div>
      <div class="flex justify-between">
        <span class="text-gray-500">Signed</span
        ><span class="text-gray-700">{{ formatDate(result.issued_at) }}</span>
      </div>
      <div class="flex justify-between">
        <span class="text-gray-500">Valid From</span
        ><span
          :class="
            result.status === 'not_yet_valid'
              ? 'text-amber-600 font-medium'
              : 'text-emerald-600 font-medium'
          "
          >{{ formatDate(result.valid_from) }}</span
        >
      </div>
      <div class="flex justify-between">
        <span class="text-gray-500">Valid Until</span
        ><span
          :class="
            result.status === 'expired'
              ? 'text-red-600 font-medium'
              : 'text-emerald-600 font-medium'
          "
          >{{ formatDate(result.valid_until) }}</span
        >
      </div>
      <div class="flex justify-between">
        <span class="text-gray-500">Hash SHA3-256</span
        ><span
          class="font-mono text-xs text-gray-600 truncate max-w-45"
          :title="result.document_hash"
          >{{ result.document_hash }}</span
        >
      </div>
      <div v-if="result.public_key_hex" class="flex justify-between">
        <span class="text-gray-500">Fingerprint</span
        ><span class="font-mono text-xs text-gray-600">{{
          result.public_key_hex?.substring(0, 8)
        }}</span>
      </div>
      <div v-if="result.metadata" class="flex justify-between">
        <span class="text-gray-500">Metadata</span
        ><span class="text-gray-700 text-right whitespace-pre-wrap">{{
          result.metadata
        }}</span>
      </div>
      <div class="flex justify-between">
        <span class="text-gray-500">Total Scans</span
        ><span class="text-gray-700">{{ result.scan_count }}</span>
      </div>
      <div v-if="result.unique_source_count" class="flex justify-between">
        <span class="text-gray-500">Unique Sources</span
        ><span
          :class="
            result.cloning_suspected
              ? 'text-orange-600 font-medium'
              : 'text-gray-700'
          "
          >{{ result.unique_source_count }}</span
        >
      </div>
      <div v-if="result.clone_risk_level" class="flex justify-between">
        <span class="text-gray-500">Clone Risk</span
        ><span
          :class="
            result.clone_risk_level === 'high'
              ? 'text-orange-600 font-medium'
              : 'text-gray-700'
          "
          >{{ result.clone_risk_level }} ({{
            result.clone_risk_score
          }}/100)</span
        >
      </div>
    </div>

    <div v-if="showActions" class="flex justify-center">
      <button
        class="px-6 py-2.5 bg-emerald-600 text-white rounded-xl hover:bg-emerald-700 active:scale-[0.98] text-sm font-semibold transition-all duration-200 shadow-sm shadow-emerald-200 cursor-pointer"
        @click="emit('reset')"
      >
        Verify Another QR
      </button>
    </div>
  </div>
</template>
