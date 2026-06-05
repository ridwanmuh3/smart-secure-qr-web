import { addCollection } from '@iconify/vue'
import lucide from '@iconify-json/lucide/icons.json'

/** Register Lucide icon collection for Iconify components. */
export default defineNuxtPlugin(() => {
  addCollection(lucide)
})
