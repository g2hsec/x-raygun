package com.xraygun.burp;

import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.internal.MontoyaObjectFactory;
import burp.api.montoya.internal.ObjectFactoryLocator;
import burp.api.montoya.proxy.http.InterceptedRequest;
import burp.api.montoya.proxy.http.InterceptedResponse;
import burp.api.montoya.proxy.http.ProxyRequestReceivedAction;
import burp.api.montoya.proxy.http.ProxyRequestToBeSentAction;
import burp.api.montoya.proxy.http.ProxyResponseReceivedAction;
import burp.api.montoya.proxy.http.ProxyResponseToBeSentAction;

import java.lang.reflect.Proxy;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/** Montoya 인터페이스의 동적 프록시 가짜 (Burp 런타임 없이 처리기·확장 초기화를 시험). */
final class Fakes {
    private Fakes() {
    }

    /** 메서드 이름 → 값 또는 Function(인자 → 값). 정의하지 않은 메서드 호출은 UnsupportedOperationException. */
    @SuppressWarnings("unchecked")
    static <T> T proxy(Class<T> type, Map<String, Object> answers) {
        return (T) Proxy.newProxyInstance(Fakes.class.getClassLoader(), new Class<?>[] {type}, (self, method, args) -> {
            String name = method.getName();
            if (!answers.containsKey(name)) {
                if (name.equals("toString") && method.getParameterCount() == 0) {
                    return "Fake" + type.getSimpleName();
                }
                if (name.equals("hashCode") && method.getParameterCount() == 0) {
                    return System.identityHashCode(self);
                }
                if (name.equals("equals") && method.getParameterCount() == 1) {
                    return self == args[0];
                }
                throw new UnsupportedOperationException(type.getSimpleName() + "." + name);
            }
            Object answer = answers.get(name);
            if (answer instanceof Function<?, ?> f) {
                return ((Function<Object[], Object>) f).apply(args == null ? new Object[0] : args);
            }
            return answer;
        });
    }

    static Map<String, Object> map(Object... kv) {
        Map<String, Object> m = new HashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            m.put((String) kv[i], kv[i + 1]);
        }
        return m;
    }

    static ByteArray bytes(byte[] data) {
        Function<Object[], Object> sub = a -> bytes(Arrays.copyOfRange(data, (Integer) a[0], (Integer) a[1]));
        return proxy(ByteArray.class, map("length", data.length, "getBytes", (Function<Object[], Object>) a -> data.clone(), "subArray", sub));
    }

    static HttpHeader header(String name, String value) {
        return proxy(HttpHeader.class, map("name", name, "value", value));
    }

    static List<HttpHeader> headers(String... kv) {
        List<HttpHeader> out = new ArrayList<>();
        for (int i = 0; i < kv.length; i += 2) {
            out.add(header(kv[i], kv[i + 1]));
        }
        return out;
    }

    static HttpService service(String host, int port, boolean secure, String ip) {
        return proxy(HttpService.class, map("host", host, "port", port, "secure", secure, "ipAddress", ip));
    }

    static Annotations annotations(String notes) {
        return proxy(Annotations.class, map("notes", notes, "hasNotes", notes != null && !notes.isEmpty()));
    }

    static HttpRequest request(String method, String path, String version, List<HttpHeader> headers, byte[] body, HttpService service,
                               boolean inScope) {
        return proxy(HttpRequest.class, map("method", method, "path", path, "httpVersion", version, "headers", headers, "body", bytes(body),
                "httpService", service, "isInScope", inScope));
    }

    static InterceptedRequest intercepted(int id, String listener, InetAddress source, HttpRequest inner, Annotations annotations) {
        return proxy(InterceptedRequest.class, map("messageId", id, "listenerInterface", listener, "sourceIpAddress", source,
                "destinationIpAddress", null, "annotations", annotations, "isInScope", (Function<Object[], Object>) a -> inner.isInScope(),
                "httpService", (Function<Object[], Object>) a -> inner.httpService()));
    }

    static InterceptedResponse response(int id, String listener, int status, String reason, String version, List<HttpHeader> headers, byte[] body,
                                        HttpRequest initiating, Annotations annotations) {
        return proxy(InterceptedResponse.class, map("messageId", id, "listenerInterface", listener, "statusCode", (short) status, "reasonPhrase",
                reason, "httpVersion", version, "headers", headers, "body", bytes(body), "initiatingRequest", initiating, "request", initiating,
                "annotations", annotations, "sourceIpAddress", null, "destinationIpAddress", null));
    }

    /** continueWith(…) 가 만든 처리 결과 기록 (arity: 팩터리 호출 인자 수, 단일 인자 = 주석 미지정). */
    record Action(String factoryMethod, int arity, Object message, Object annotations) {
    }

    static final List<Action> ACTIONS = java.util.Collections.synchronizedList(new ArrayList<>());

    /** ObjectFactoryLocator.FACTORY 를 기록용 가짜로 설치 (Burp 밖에서는 null). */
    static void installFactory() {
        ACTIONS.clear();
        ObjectFactoryLocator.FACTORY = (MontoyaObjectFactory) Proxy.newProxyInstance(Fakes.class.getClassLoader(),
                new Class<?>[] {MontoyaObjectFactory.class}, (self, method, args) -> {
                    String name = method.getName();
                    Object message = args != null && args.length > 0 ? args[0] : null;
                    Object annotations = args != null && args.length > 1 ? args[1] : null;
                    Action action = new Action(name, args == null ? 0 : args.length, message, annotations);
                    ACTIONS.add(action);
                    Class<?> type = method.getReturnType();
                    if (type == ProxyRequestReceivedAction.class || type == ProxyRequestToBeSentAction.class
                            || type == ProxyResponseReceivedAction.class || type == ProxyResponseToBeSentAction.class) {
                        return proxy(type, map("request", message, "response", message, "annotations", annotations, "action", null));
                    }
                    throw new UnsupportedOperationException("factory " + name);
                });
    }
}
