// Data access stubs for the demo.
module.exports.Project = {
  async login() { return { id: "u1" }; },
  async adminLogin() { return { ok: true }; },
  async findByIdAndDelete() {},
  async deleteOne() {},
};
