Java.perform(function () {
  const Log = Java.use("android.util.Log");
  Log.d.overload("java.lang.String", "java.lang.String").implementation = function (tag, msg) {
    send({ tag: tag, msg: msg });
    return this.d(tag, msg);
  };
});
